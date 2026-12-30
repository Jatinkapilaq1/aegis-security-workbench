"""OR-2B1 Execution Proof Ledger (docs/specs/proof_contract_v1.md).

Distinct from OR-2A investigation records (the STORY of the investigation) and CR3
evidence records (WHAT WAS OBSERVED): this additive layer preserves PROOF that an HTTP
exchange or command execution actually occurred through authorized AEGIS execution paths -
the sanitized transcript, bounded output excerpts, and provenance closure to the exact
TestRecord -> ResultRecord -> evidence that the execution backed (OR-2B1 brief §1-§16).

Design rules (OR-2B1 brief; mirrors OR-2A investigation):
- Additive only. Reuses the OR-1 ID grammar convention and the session's atomic JSON
  persistence. Never rewrites existing mechanisms.
- Redaction-first (brief §12): secrets are NEVER persisted raw. Every URL/header/cookie/
  query/body/stdout/stderr value is deterministically redacted at capture time, so the
  stored ledger is already the sanitized raw-internal proof. Full raw artifacts may be
  retained by the operator OUTSIDE the product store and referenced via artifact_refs.
- Bounded excerpts (brief §6): no unbounded transcript is ever stored. Caps are module
  constants; truncation is flagged honestly (original_size / truncated).
- executed truth (brief §5/§8): `executed=True` may ONLY be claimed by an actually-
  dispatched request or actually-run command (the capture builders). Templates and
  recommendations record `executed=False` with execution_class template/recommended/
  reproduction. source=ai-proposed can never claim execution.
- PROVENANCE CLOSURE (brief §14-§17; mirrors hardening §2 + the provenance-closure
  patch): a client-visible executed proof requires the exact TestRecord -> ResultRecord ->
  evidence closure in the SAME session, resolving, with non-empty evidence (or the honest
  negative-test discharge of a tested_not_observed ResultRecord). A proof never borrows a
  test, result, or evidence from elsewhere in the assessment.
- Feature-gated read surface (brief §24): additive persistence works regardless of
  FEATURE_PROOF; only the API read/resolve surface is gated.
"""
import hashlib
import json
import re
import time
from urllib.parse import parse_qsl, quote_plus, urlsplit, urlunsplit

from config import settings
from aegis.intel.investigation import (DISCLOSURE_RESTRICTED, RESULT_OUTCOMES,
                                       SOURCE, VISIBILITY)

SCHEMA_VERSION = 1

# ---- proof record types (brief §2) ----------------------------------------
# http_exchange | command_execution | output_excerpt | redaction | proof_artifact
PROOF_TYPES = ("http_exchange", "command_execution", "output_excerpt", "redaction",
               "proof_artifact")

# ---- execution truth classes (brief §8) ------------------------------------
# Distinguished so an actually-executed exchange is never confused with a template,
# a recommended-but-not-run command, or a reproduction of a known pattern on another asset.
EXECUTION_CLASSES = ("executed", "template", "recommended", "reproduction")

# ---- provenance source (shared with OR-2A §16) -----------------------------
# deterministic | engine-derived | operator-supplied | ai-proposed (imported)

# ---- client-visible proof types --------------------------------------------
# Redaction/artifact records are ledger metadata; they ride the parent exchange's client
# view and are never themselves disclosed (brief §13 keeps the raw/client split).
_PROMOTABLE = ("http_exchange", "command_execution", "output_excerpt")

# ---- session index key -----------------------------------------------------
INDEX_KEY = "proof"

# ---- bounded-excerpt caps (brief §6) ---------------------------------------
HTTP_BODY_CAP = 4000
STDIO_CAP = 2000
EXCERPT_CAP = 2000
HEADER_VALUE_CAP = 512
REDIRECT_CHAIN_CAP = 16
SESSION_PROOF_RECORD_CAP = 1000

# ---- secret deny-names (brief §12) -----------------------------------------
_DENY_NAMES = (
    "api_key", "apikey", "access_token", "refresh_token", "token", "auth",
    "authorization", "session", "sessionid", "session_id", "cookie", "set-cookie",
    "password", "pass", "passwd", "pwd", "secret", "private_key", "signature", "sig",
    "cc_number", "card_number", "cvv", "otp", "one_time_password")
_DENY_TOKENS = (
    "password", "passwd", "pwd", "secret", "token", "auth", "key", "signature",
    "credential", "sesh", "bearer", "otp", "cvv")

_MASK = "<REDACTED>"

# Secret-name key list shared by the deterministic redaction regexes (exact name, then
# coerced loose tokens). "authorization"/"proxy-authorization"/"set-cookie" included so
# header echoes and cookie signatures never leak.
_SECRET_KEY_LIST = (
    r"password|passwd|pwd|secret|token|auth|authorization|proxy-authorization|"
    r"api[_-]?key|access[_-]?token|refresh[_-]?token|session|session[_-]?id|click|"
    r"private[_-]?key|signature|sig|cvv|otp|one[_-]?time[_-]?password|"
    r"cc[_-]?number|card[_-]?number|set[_-]?cookie|cookie")

# Regexes used by the deterministic redaction pipeline.
_JSON_PAIR = re.compile(
    r'("(?:\b(?:' + _SECRET_KEY_LIST + r')\b)"\s*:\s*)'
    r'("(?:[^"\\]|\\.)*"|(?:[0-9.\-eE]+)|(?:true|false|null))', re.I)
_JS_PAIR = re.compile(
    r"('(?:\b(?:' + _SECRET_KEY_LIST + r')\b)'\s*:\s*)"
    r"('(?:[^'\\]|\\.)*'|(?:[0-9.\-eE]+)|(?:true|false|null))", re.I)
_FORM_FIELD = re.compile(
    r"(^|&)((?:\b(?:" + _SECRET_KEY_LIST + r")\b))=[^&]*", re.I)
_GENERIC_PAIR = re.compile(
    r"(^|[\s,;&(])((?:\b(?:" + _SECRET_KEY_LIST + r")\b))"
    r"\s*[=:]?\s*[^=\s,\";&)}]+", re.I)


def secret_name(name):
    """Whether a header/query/cookie/field name is a must-redact secret name."""
    key = str(name).strip().lower()
    if key in _DENY_NAMES:
        return True
    return any(t in key for t in _DENY_TOKENS)


# =============================================================================
# Deterministic redaction pipeline (pure functions, unit-testable)
# =============================================================================
def _merge_state(record, classes, count):
    state = record["redaction_state"]
    if count:
        state["redacted"] = True
        state["count"] += int(count)
        state["classes"] = sorted(set(state["classes"] + (list(classes) or [])))
    return record


def _encode_query(pairs):
    """Deterministic query encoding: non-secret values get standard percent-encoding,
    while the redaction mask is emitted literally (it contains no reserved characters) so
    every redaction is greppable and identical across captures."""
    return "&".join(
        f"{quote_plus(str(k))}={quote_plus(str(v)) if v != _MASK else _MASK}"
        for k, v in pairs)


def redact_url(url):
    """Sanitize a URL: strip userinfo credentials and redact sensitive query/fragment
    parameter values. Returns (url, redacted, classes, count)."""
    classes, count = [], 0
    if not url:
        return "", False, classes, 0
    parts = urlsplit(url)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
        classes.append("url_credential")
        count += 1
    query = parts.query
    fragment = parts.fragment
    if query:
        redacted = []
        changed = False
        for k, v in parse_qsl(query, keep_blank_values=True):
            if secret_name(k):
                redacted.append((k, _MASK))
                changed = True
                classes.append("sensitive_query_param")
            else:
                redacted.append((k, v))
        query = _encode_query(redacted)
        if changed:
            count += sum(1 for _, v in redacted if v == _MASK)
    if fragment and "=" in fragment:
        redacted = []
        changed = False
        for k, v in parse_qsl(fragment, keep_blank_values=True):
            if secret_name(k):
                redacted.append((k, _MASK))
                changed = True
                classes.append("token_in_fragment")
            else:
                redacted.append((k, v))
        fragment = _encode_query(redacted)
        if changed:
            count += sum(1 for _, v in redacted if v == _MASK)
    result = urlunsplit((parts.scheme, netloc, parts.path, query, fragment))
    return result, bool(count or netloc != parts.netloc), classes, count


def redact_header_value(name, value):
    """Sanitize one header value. Authorization carries a scheme-prefix proof (Bearer
    <REDACTED>); Cookie/Set-Cookie values are redacted per cookie; everything else with a
    deny-name is fully masked. Returns (value, redacted, classes)."""
    name = str(name)
    value = str(value)
    low = name.lower()
    if low in ("authorization", "proxy-authorization"):
        for scheme in ("Bearer", "Basic", "Digest", "Token"):
            if value.lower().startswith(scheme.lower()):
                rest = value[len(scheme):]
                if rest.strip():
                    return f"{scheme} {_MASK}", True, ["authorization_header"]
        return _MASK, True, ["authorization_header"]
    if low in ("cookie", "set-cookie"):
        return redact_cookies(value)
    if secret_name(low):
        return _MASK, True, ["sensitive_header"]
    return value, False, []


def redact_cookies(value):
    """Redact each secret cookie value, keep the rest. Returns (value, redacted, classes)."""
    if not value:
        return value, False, []
    cookies = value.split(";")
    redacted, changed = [], False
    for part in cookies:
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            k, _, v = part.partition("=")
            if secret_name(k):
                redacted.append(f"{k}={_MASK}")
                changed = True
            else:
                redacted.append(part)
        else:
            redacted.append(part)
    if changed:
        return "; ".join(redacted), True, ["cookie"]
    return value, False, []


def redact_headers_list(pairs):
    """Normalize headers (dict, list of pairs, or list of {name,value}) into a sanitized
    ordered list, tracking redaction state. Returns {"headers": [...], "count", "classes"}."""
    count, classes = 0, []
    items = []
    if isinstance(pairs, dict):
        source = list(pairs.items())
    else:
        source = []
        for p in pairs or []:
            if isinstance(p, dict):
                source.append((p.get("name"), p.get("value")))
            else:
                source.append(tuple(p))
    for name, value in source:
        if value is None:
            value = ""
        sanitized, redacted, cls = redact_header_value(name, value)
        if redacted:
            count += 1
            classes.extend(cls)
        if len(sanitized) > HEADER_VALUE_CAP:
            sanitized = sanitized[:HEADER_VALUE_CAP]
        items.append({"name": str(name), "value": sanitized})
    return {"headers": items, "count": count, "classes": sorted(set(classes))}


def redact_json_body(text):
    """Mask secret-name values in JSON and single-quoted JS object bodies."""
    if not text:
        return text, 0
    body, n = _JSON_PAIR.subn(lambda m: m.group(1) + '"' + _MASK + '"', text)
    body, n2 = _JS_PAIR.subn(lambda m: m.group(1) + "'" + _MASK + "'", body)
    return body, n + n2


def redact_form_body(text):
    """Mask secret-name values in application/x-www-form-urlencoded bodies."""
    if not text:
        return text, 0
    body, n = _FORM_FIELD.subn(lambda m: m.group(1) + m.group(2) + "=" + _MASK, text)
    return body, n


def redact_generic(text):
    """Mask secret-name `key=value` / `key: value` tokens in free text (stdout, stderr,
    reflected response bodies)."""
    if not text:
        return text, 0
    body, n = _GENERIC_PAIR.subn(lambda m: m.group(1) + m.group(2) + "=" + _MASK, text)
    return body, n


_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>()\[\]{}]+")
_QUERY_TOKENS = re.compile(
    r"([?&])((?:\b(?:" + _SECRET_KEY_LIST + r")\b)=)([^&\s\"'<>`]+)", re.I)


def _redact_embedded_urls(text):
    """Sanitize whole URLs that appear inside a body (servers often echo a request URL
    back, which would otherwise leak the query/fragment secrets we already stripped from
    the structured request fields)."""
    state = {"n": 0}
    def _sub(m):
        safe, red, _cls, n = redact_url(m.group(0))
        if red:
            state["n"] += n
        return safe
    return _URL_IN_TEXT.sub(_sub, text), state["n"]


def _redact_query_tokens(text):
    """Redact `?key=value` / `&key=value` sequences wherever they appear (a server may
    echo just the request path + query back at us)."""
    state = {"n": 0}
    def _sub(m):
        state["n"] += 1
        return m.group(1) + m.group(2) + _MASK
    return _QUERY_TOKENS.sub(_sub, text), state["n"]


def redact_text_body(text):
    """Deterministic body redaction for text request bodies (form / JSON / generic,
    plus query tokens and URLs that servers may echo back)."""
    body, n = redact_form_body(text)
    body, n2 = redact_json_body(body)
    body, n3 = redact_generic(body)
    body, n4 = _redact_query_tokens(body)
    body, n5 = _redact_embedded_urls(body)
    return body, n + n2 + n3 + n4 + n5


# =============================================================================
# Bounded excerpt / output sampling (brief §6)
# =============================================================================
def _nontext_ratio(sample):
    if not sample:
        return 0.0
    bad = sum(1 for b in sample if (b < 32 and b not in (9, 10, 13)) or b > 126)
    return bad / len(sample)


def body_block(raw, limit=HTTP_BODY_CAP):
    """Sample a request/response body or stream into a bounded, honestly-flagged block.
    Never persists more than `limit` characters; captures the full-length hash so the
    retained proof can vouch for the whole artifact without storing it."""
    if raw is None:
        return {"content": "", "original_size": 0, "excerpt_size": 0,
                "truncated": False, "binary": False, "encoding": "none", "sha256": None}
    if isinstance(raw, bytes):
        digest = hashlib.sha256(raw).hexdigest()
        total = len(raw)
        sample = raw[:limit]
        binary = any(b == 0 for b in sample) or _nontext_ratio(sample) > 0.3
        if binary:
            return {"content": repr(sample), "original_size": total,
                    "excerpt_size": len(sample), "truncated": len(sample) < total,
                    "binary": True, "encoding": "escaped-repr", "sha256": digest}
        return {"content": sample.decode("utf-8", "replace"), "original_size": total,
                "excerpt_size": len(sample), "truncated": len(sample) < total,
                "binary": False, "encoding": "utf-8-replace", "sha256": digest}
    text = str(raw)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {"content": text[:limit], "original_size": len(text),
            "excerpt_size": min(len(text), limit), "truncated": len(text) > limit,
            "binary": False, "encoding": "text", "sha256": digest}


def _redact_block(block, redactor):
    """Apply a redactor to a text excerpt block, mutating content in place. Returns
    (classes, count)."""
    if block.get("binary") or not block.get("content"):
        return [], 0
    sanitized, n = redactor(block["content"])
    if n:
        block["content"] = sanitized
        block["redaction_applied"] = {"count": n}
        return ["redaction_generic"], n
    return [], 0


# =============================================================================
# Common record construction (§3, mirrors OR-2A)
# =============================================================================
def proof_id(sid, ptype, seq):
    return f"proof:{sid}:{ptype}:{seq}"


def _base(sid, ptype, seq, **kw):
    executed = bool(kw.get("executed", False))
    rec = {
        "record_id": proof_id(sid, ptype, seq),
        "proof_id": proof_id(sid, ptype, seq),
        "session_id": sid,
        "timestamp": kw.get("timestamp", time.time()),
        "record_type": ptype,
        "proof_type": ptype,
        "source": kw.get("source", "deterministic"),
        "client_visibility": kw.get("client_visibility", "INTERNAL"),
        "evidence_refs": list(kw.get("evidence_refs") or []),
        "finding_refs": list(kw.get("finding_refs") or []),
        "parent_refs": list(kw.get("parent_refs") or []),
        "created_by": kw.get("created_by", "aegis"),
        "schema_version": SCHEMA_VERSION,
        "created_at": kw.get("created_at", time.time()),
        "executed": executed,
        "execution_class": kw.get("execution_class")
        or ("executed" if executed else "template"),
        "engine_or_tool": kw.get("engine_or_tool"),
        "asset": kw.get("asset"),
        "test_ref": kw.get("test_ref"),
        "result_ref": kw.get("result_ref"),
        "artifact_refs": list(kw.get("artifact_refs") or []),
        "redaction_state": {"redacted": False, "classes": [], "count": 0},
    }
    return rec


def _validate_source(source):
    if source not in SOURCE:
        raise ValueError(f"invalid source {source!r}; expected one of {SOURCE}")
    return source


def _validate_visibility(visibility):
    if visibility not in VISIBILITY:
        raise ValueError(f"invalid client_visibility {visibility!r}; "
                         f"expected one of {VISIBILITY}")
    return visibility


# =============================================================================
# Record builders (capture adapters; called at actual-execution boundaries)
# =============================================================================
def http_exchange_record(sid, seq, **kw):
    """Build an HTTP exchange proof from an actually-dispatched request (or a template).
    Secrets in URL/headers/cookies/bodies are redacted and bodies are bounded before the
    record is stored. `executed` defaults True because this builder is the capture
    adapter; pass executed=False + execution_class template/recommended for non-runs."""
    for field in ("method", "url", "status"):
        if not kw.get(field):
            raise ValueError(f"http_exchange_record requires {field}")
    method = str(kw["method"]).upper()
    safe_url, url_redacted, url_classes, url_count = redact_url(kw["url"])

    req_headers = redact_headers_list(kw.get("request_headers") or {})
    resp_headers = redact_headers_list(kw.get("response_headers") or {})
    req_body = body_block(kw.get("request_body"), HTTP_BODY_CAP)
    resp_body = body_block(kw.get("response_body"), HTTP_BODY_CAP)

    classes = list(url_classes)
    count = url_count
    if req_headers["count"]:
        count += req_headers["count"]
        classes.extend(req_headers["classes"])
    if resp_headers["count"]:
        count += resp_headers["count"]
        classes.extend(resp_headers["classes"])
    if req_body.get("content"):
        r, n = redact_text_body(req_body["content"])
        if n:
            req_body["content"] = r
            count += n
            classes.append("redaction_generic")
    if resp_body.get("content"):
        r, n = redact_text_body(resp_body["content"])
        if n:
            resp_body["content"] = r
            count += n
            classes.append("redaction_generic")

    chain = _redirect_chain(kw.get("redirect_chain"))

    rec = _base(sid, "http_exchange", seq, **kw)
    rec["proof"] = {
        "request": {
            "method": method,
            "url": safe_url,
            "url_redacted": url_redacted,
            "headers": req_headers["headers"],
            "headers_redacted": req_headers["count"] > 0,
            "body": req_body,
        },
        "response": {
            "status": int(kw["status"]),
            "headers": resp_headers["headers"],
            "headers_redacted": resp_headers["count"] > 0,
            "body": resp_body,
            "content_type": kw.get("response_content_type"),
            "content_length": resp_body["original_size"],
        },
        "execution": {
            "started_at": kw.get("started_at") or time.time(),
            "completed_at": kw.get("completed_at") or time.time(),
            "duration_ms": kw.get("duration_ms"),
            "redirect_chain": chain,
            "request_id": kw.get("request_id"),
        },
    }
    return _merge_state(rec, sorted(set(classes)), count)


def _redirect_chain(chain):
    """Normalize + sanitize + cap the redirect chain."""
    if not chain:
        return []
    out = []
    for hop in chain[:REDIRECT_CHAIN_CAP]:
        src = hop.get("from") or hop.get("source")
        dst = hop.get("to") or hop.get("location")
        if src:
            src, *_ = redact_url(src)
        if dst:
            dst, *_ = redact_url(dst)
        out.append({"from": src, "to": dst, "status": hop.get("status")})
    if len(chain) > REDIRECT_CHAIN_CAP:
        out.append({"truncated": True})
    return out


def command_execution_record(sid, seq, **kw):
    """Build a command-execution proof from an actually-run command (or a template).
    stdout/stderr are bounded + redacted; env is NEVER persisted - only a non-secret
    summary ({count, secrets_protected}). `executed` defaults True (capture adapter)."""
    for field in ("executable", "argv", "exit_code"):
        if kw.get(field) is None:
            raise ValueError(f"command_execution_record requires {field}")

    stdout = body_block(kw.get("stdout"), STDIO_CAP)
    stderr = body_block(kw.get("stderr"), STDIO_CAP)
    classes, count = [], 0
    for block in (stdout, stderr):
        cls, n = _redact_block(block, redact_generic)
        if n:
            classes.extend(cls)
            count += n

    argv = []
    for arg in kw.get("argv") or []:
        if isinstance(arg, str) and "://" in arg:
            sanitized, *_ = redact_url(arg)
            argv.append(sanitized)
        else:
            argv.append(str(arg))

    env = kw.get("env") or {}
    env_summary = None
    if env:
        env_summary = {
            "count": len(env),
            "secrets_protected": any(secret_name(k) for k in env),
        }

    rec = _base(sid, "command_execution", seq, **kw)
    rec["proof"] = {
        "executable": str(kw["executable"]),
        "argv": argv,
        "cwd": kw.get("cwd"),
        "mode": kw.get("mode") or "isolated_subprocess",
        "exit_code": int(kw["exit_code"]),
        "timed_out": bool(kw.get("timed_out", False)),
        "cancelled": bool(kw.get("cancelled", False)),
        "interrupted": bool(kw.get("interrupted", False)),
        "stdout": stdout,
        "stderr": stderr,
        "env_summary": env_summary,
        "execution": {
            "started_at": kw.get("started_at") or time.time(),
            "completed_at": kw.get("completed_at") or time.time(),
            "duration_ms": kw.get("duration_ms"),
        },
    }
    return _merge_state(rec, sorted(set(classes)), count)


def output_excerpt_record(sid, seq, **kw):
    """A bounded sample of one stream tied to its parent exchange/execution record.
    Links real proof: the excerpt inherits executed truth + linkage ONLY from its direct
    parent_ref (no borrowing from unrelated records)."""
    for field in ("source_proof_ref", "stream", "content"):
        if kw.get(field) is None:
            raise ValueError(f"output_excerpt_record requires {field}")
    block = body_block(kw.get("content"), EXCERPT_CAP)
    classes, count = _redact_block(block, redact_generic)
    rec = _base(sid, "output_excerpt", seq, **kw)
    rec["parent_refs"] = [kw["source_proof_ref"]]
    block["stream"] = str(kw["stream"])
    block["content_type"] = kw.get("content_type", "text/plain")
    rec["proof"] = block
    return _merge_state(rec, classes, count)


def redaction_record(sid, seq, **kw):
    """Ledger metadata recording which redaction classes were applied (deterministic).
    Never client-visible on its own; it rides the parent exchange's client view."""
    target = kw.get("target_ref")
    if target is None:
        raise ValueError("redaction_record requires target_ref")
    rec = _base(sid, "redaction", seq, **kw)
    rec["client_visibility"] = "INTERNAL"
    rec["proof"] = {
        "target_ref": str(target),
        "redacted": bool(kw.get("redacted", True)),
        "classes": sorted(set(kw.get("classes") or [])),
        "count": int(kw.get("count") or 0),
        "redacted_fields": sorted(set(kw.get("redacted_fields") or [])),
    }
    return rec


def proof_artifact_record(sid, seq, **kw):
    """Ledger metadata referencing an operator-retained raw artifact (outside the product
    store). The ledger stores only the reference + integrity hash, never the raw bytes."""
    target = kw.get("proof_ref")
    if target is None:
        raise ValueError("proof_artifact_record requires proof_ref")
    rec = _base(sid, "proof_artifact", seq, **kw)
    rec["client_visibility"] = "INTERNAL"
    rec["proof"] = {
        "proof_ref": str(target),
        "kind": str(kw.get("kind") or "raw_artifact"),
        "path": str(kw.get("path") or ""),
        "sha256": kw.get("sha256"),
        "size": kw.get("size"),
        "content_type": kw.get("content_type"),
        "description": kw.get("description"),
    }
    return rec


# =============================================================================
# Session index (additive, session-scoped store; mirrors OR-2A §12/§13)
# =============================================================================
def _store(session):
    idx = getattr(session, "data", {}).get(INDEX_KEY)
    if not isinstance(idx, dict):
        return {"_seq": 0, "records": {}}
    if not isinstance(idx.get("records"), dict):
        return {"_seq": idx.get("_seq", 0), "records": {}}
    return idx


def _next_seq(store):
    return int(store.get("_seq") or 0)


def _proof_local(session, pid):
    """Proof-ledger-local resolution (records added to this session's proof store)."""
    return _store(session)["records"].get(pid)


def _inherit_excerpt_linkage(session, record):
    """An output_excerpt inherits executed truth + linkage ONLY from its direct parent_ref
    when it carries none of its own (no borrowing from elsewhere in the assessment). An
    excerpt whose parent is missing or non-executed can never claim execution."""
    if record.get("proof_type", record.get("record_type")) != "output_excerpt":
        return record
    parent = (record.get("parent_refs") or [None])[0]
    p = _proof_local(session, parent) if parent else None
    if p is None:
        record["executed"] = False
        record["execution_class"] = "template"
        return record
    if record.get("evidence_refs") or record.get("test_ref") or record.get("result_ref"):
        return record
    for key in ("test_ref", "result_ref", "evidence_refs", "finding_refs", "asset",
                "executed", "execution_class"):
        if key in p:
            record[key] = p[key]
    return record


def _execution_gate(record):
    """executed-truth consistency (brief §5/§8): a claim that something ran must be an
    actually-executed capture, and the AI can never claim runtime execution. Rejects the
    record rather than silently preserving a false claim."""
    source = record.get("source", "deterministic")
    executed = bool(record.get("executed", False))
    cls = record.get("execution_class", "executed" if executed else "template")
    if cls not in EXECUTION_CLASSES:
        raise ValueError(f"invalid execution_class {cls!r}; "
                         f"expected one of {EXECUTION_CLASSES}")
    if source == "ai-proposed" and executed:
        raise ValueError("ai-proposed proof cannot claim executed=True (the AI cannot "
                         "attest runtime execution)")
    if cls == "executed" and not executed:
        raise ValueError("execution_class 'executed' requires executed=True "
                         "(a proof cannot claim it ran without the executed flag)")
    if executed and cls != "executed":
        raise ValueError("executed=True requires execution_class 'executed'")
    record["executed"] = executed
    record["execution_class"] = cls
    return record


def _content_hash(record):
    """Stable integrity hash of the sanitized proof payload (excludes volatile metadata
    like record_id/timestamps). Deterministic across reload."""
    payload = record.get("proof") or {}
    if isinstance(payload, dict) and isinstance(payload.get("execution"), dict):
        # wall-clock started_at/completed_at are stamped at capture, not payload
        # truth; excluding them keeps the hash stable for identical logical events
        clone = {k: v for k, v in payload.items()}
        clone["execution"] = {k: v for k, v in payload["execution"].items()
                              if k not in ("started_at", "completed_at")}
        payload = clone
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str,
                   separators=(",", ":")).encode("utf-8")).hexdigest()


def add(session, record):
    """Append one proof record to the session's durable ledger. Session binding is
    authoritative (re-keyed to session.sid + high-water seq). Enforces executed-truth,
    promotion type rules, and the per-session cap. Returns the proof_id."""
    sid = session.sid
    store = session.data.setdefault(INDEX_KEY, {"_seq": 0, "records": {}})
    seq = _next_seq(store)
    rec = dict(record)
    rec = _inherit_excerpt_linkage(session, rec)
    rec = _execution_gate(rec)

    ptype = rec.get("proof_type", rec.get("record_type"))
    if ptype not in PROOF_TYPES:
        raise ValueError(f"invalid proof_type {ptype!r}; expected one of {PROOF_TYPES}")
    rec["record_type"] = ptype
    rec["proof_type"] = ptype
    _validate_source(rec.get("source", "deterministic"))
    _validate_visibility(rec.get("client_visibility", "INTERNAL"))
    if ptype not in _PROMOTABLE and rec.get("client_visibility") in DISCLOSURE_RESTRICTED:
        rec["client_visibility"] = "INTERNAL"
        rec["demoted_reason"] = ("ledger-metadata record type never promoted to "
                                 "client-visible proof")

    rec["proof_id"] = proof_id(sid, ptype, seq)
    rec["record_id"] = rec["proof_id"]
    rec["session_id"] = sid
    if ptype in _PROMOTABLE:
        rec["content_hash"] = _content_hash(rec)

    if len(store.get("records") or {}) >= SESSION_PROOF_RECORD_CAP:
        raise ValueError(f"proof ledger is at its cap of {SESSION_PROOF_RECORD_CAP} "
                         "records for this session")
    store["_seq"] = seq + 1
    store.setdefault("records", {})[rec["proof_id"]] = rec
    return rec["proof_id"]


# =============================================================================
# Read / list / resolve (brief §19)
# =============================================================================
def read(session, pid):
    return _store(session)["records"].get(pid)


def list_by_session(session, proof_type=None):
    store = _store(session)
    recs = store["records"]
    if proof_type is not None:
        recs = {k: v for k, v in recs.items() if v.get("proof_type") == proof_type}
    return sorted(recs.values(), key=lambda r: r.get("timestamp", 0), reverse=True)


def resolve(session, pid):
    return _store(session)["records"].get(pid)


def sorted_record_ids(session):
    return sorted(_store(session)["records"].keys())


# =============================================================================
# PROVENANCE CLOSURE + effective visibility (brief §14-§17)
# =============================================================================
def _resolve_in_session(session, rid):
    """Resolve an investigation-store ref (TestRecord/ResultRecord) for a proof's
    provenance closure. Delegates to the OR-2A store so proof closure is aligned with the
    investigation gates (no separate graph or second source of truth)."""
    from aegis.intel import investigation as _inv
    return _inv._resolve_in_session(session, rid)


def _evidence_ok(session, refs):
    from aegis.intel import investigation as _inv
    for ref in refs or []:
        hit = _inv.resolve(session, ref)
        if hit is None or hit.get("kind") != "evidence":
            return False
    return True


def _result_discharges_negative(session, record):
    """An executed proof with no evidence may still be client-visible when its linked
    ResultRecord honestly recorded tested_not_observed - the positive negative IS the
    discharge (brief §16: absence claims are grounded, never fabricated)."""
    rref = record.get("result_ref")
    r = _resolve_in_session(session, rref) if rref else None
    return bool(r and r.get("record_type") == "result"
                and r.get("outcome") == "tested_not_observed")


def _proof_grounding_ok(session, record):
    """Positive, no-borrowing grounding for an executed proof:
       proof -> test_ref -> TestRecord (completed) -> result_ref -> ResultRecord (whose
       test_ref is THIS proof's test_ref) -> evidence_refs (resolving) OR the honest
       tested_not_observed discharge. A proof never borrows a test/result/evidence from
       elsewhere in the assessment."""
    if record.get("execution_class") != "executed" or not record.get("executed"):
        return False
    ev = list(record.get("evidence_refs") or [])
    evidence_present = bool(ev) and _evidence_ok(session, ev)
    discharge = _result_discharges_negative(session, record)
    if not evidence_present and not discharge:
        return False
    tid = record.get("test_ref")
    t = _resolve_in_session(session, tid) if tid else None
    if tid and not (t and t.get("record_type") == "test"):
        return False
    rref = record.get("result_ref")
    if tid and not rref:
        return False
    if rref:
        r = _resolve_in_session(session, rref)
        if not (r and r.get("record_type") == "result"):
            return False
        if r.get("test_ref") != tid:
            return False
        if discharge:
            return True
    return bool(evidence_present)


def effective_visibility(session, record):
    """Authoritative disclosure policy. DISCLOSURE_RESTRICTED proof records are surfaced
    only with positive closure; everything else demotes to INTERNAL. INTERNAL/NEVER_REPORT
    records are returned unchanged."""
    desired = record.get("client_visibility", "INTERNAL")
    if desired not in DISCLOSURE_RESTRICTED:
        return desired
    if _proof_grounding_ok(session, record):
        return desired
    return "INTERNAL"


def client_view(session, record):
    """The client-safe derivative of a proof record (brief §13): the same record with its
    effective visibility, without operator-internal artifact paths. Only CLIENT_SAFE and
    CLIENT_REDACTED records with positive closure surface; INTERNAL, SENSITIVE,
    NEVER_REPORT, and any demoted record are hidden (acceptance §2 - the client path
    fails closed)."""
    desired = record.get("client_visibility", "INTERNAL")
    if desired not in ("CLIENT_SAFE", "CLIENT_REDACTED"):
        return None
    eff = effective_visibility(session, record)
    if eff != desired:
        return None
    out = {k: v for k, v in record.items()
           if k not in ("artifact_refs", "content_hash", "created_by")}
    out["effective_visibility"] = eff
    out["artifacts_count"] = len(record.get("artifact_refs") or [])
    out["_client"] = True
    return out