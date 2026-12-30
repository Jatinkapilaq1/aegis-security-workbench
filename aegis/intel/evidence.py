"""CR3 evidence capture at the engine-result normalization boundary
(docs/specs/investigation_contract_v1.md §3).

Evidence records are created **only** here - the same boundary where agent._dedupe and
ui.emit_data("findings", ...) operate. Records are captured verbatim from each finding's
`evidence` field; a finding with no machine evidence yields no record (honest-empty).
The AI never creates, edits, or summarizes an evidence record.

Evidence & Policy Core hardening (additive):
- Each record carries an integrity digest over its verbatim `raw` payload.
- Each record carries source/engine/session/actor/organization attribution.
- Each record carries an explicit `verification_state` (default ``unverified``); only a
  real completed verification run may move it, and changing the raw payload resets it.
- Each record carries an append-only, hash-chained custody ledger. ``custody_chain_valid``
  recomputes the chain; ``verify_record`` also re-hashes the raw payload.
"""
import hashlib
import json
import threading
import time

EVIDENCE_CAP = 200
RAW_CAP = 1000
INTEGRITY_ALGORITHM = "sha256"
GENESIS = "0" * 64
UNVERIFIED = "unverified"
VERIFICATION_STATES = frozenset({"unverified", "verified", "failed", "unavailable"})
_EVIDENCE_LOCK = threading.RLock()


def _as_dict(value):
    """Never let a malformed stored field crash a trust decision."""
    return value if isinstance(value, dict) else {}


def _as_dict_list(value):
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, dict)]


def _payload_fingerprint(payload):
    """Canonical digest for certificates, using the artifact canonicalization rule."""
    try:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False)
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _next_seq(session, records=None):
    """Monotonic sequence above both the counter and every stored record id."""
    try:
        counter = int(session.data.get("_evidence_seq") or 0)
    except (TypeError, ValueError):
        counter = 0
    source = records if records is not None else (
        _as_dict(session.data.get("evidence")).get("evidence") or [])
    used = []
    for rec in _as_dict_list(source):
        try:
            if rec.get("seq") is not None:
                used.append(int(rec["seq"]) + 1)
        except (TypeError, ValueError):
            continue
    return max([counter] + used)


def record_binding_valid(record, sid):
    """True only when a record belongs to `sid` by both field and stable id prefix.

    Both checks matter: a copied record can have its ``session_id`` field rewritten
    while keeping an id that proves its origin, and vice versa.
    """
    if not isinstance(record, dict) or sid is None:
        return False
    if record.get("session_id") != sid:
        return False
    return str(record.get("id") or "").startswith(f"evid:{sid}:ev:")


def finding_id(f):
    """Stable finding key built from the exact fields agent._dedupe dedupes on
    (`name`, `matched_at`) plus `source`, so a finding that survives dedupe has a unique,
    deterministic id and distinct engines never collide (§3.2)."""
    return f"{f.get('name')}|{f.get('matched_at')}|{f.get('source')}"


def _evidence_of(f):
    """The machine-evidence string of a finding, or None (no evidence record)."""
    raw = f.get("evidence")
    if isinstance(raw, str) and raw.strip():
        # Whitespace is useful evidence too (for example exact response excerpts).
        # Use strip only to decide whether the field is empty; preserve its content.
        return raw
    return None


def _digest(raw):
    return hashlib.sha256((raw or "").encode("utf-8")).hexdigest()


def _case_ref(sid, index):
    """The case-file reference for the same finding (1:1 with casefile.finding_ref)."""
    return f"case:{sid}:finding:{index}"


def _canonical(event):
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _custody_entry(previous, seq, event, actor, at, digest, detail=None):
    entry = {
        "seq": int(seq),
        "event": str(event),
        "actor": str(actor or "anonymous"),
        "at": float(at),
        "digest": str(digest),
        "algorithm": INTEGRITY_ALGORITHM,
        "prev": str(previous or GENESIS),
    }
    if detail:
        entry["detail"] = str(detail)[:500]
    entry["hash"] = hashlib.sha256(_canonical(entry).encode("utf-8")).hexdigest()
    return entry


def _append_custody(record, event, actor, at, digest, detail=None):
    """Append one hash-chained custody entry (returns a new record).

    A malformed or already-broken chain is never repaired by appending: that would
    launder a corrupted ledger into a fresh, apparently valid one. The caller keeps
    the original (invalid) ledger, so downstream trust checks still fail closed.
    """
    raw_custody = record.get("custody")
    if not _custody_linkage_valid(record):
        return dict(record)
    custody = list(raw_custody)
    previous = _as_dict(custody[-1]).get("hash") if custody else None
    previous = previous or GENESIS
    custody.append(_custody_entry(previous, len(custody), event, actor, at, digest, detail))
    updated = dict(record)
    updated["custody"] = custody
    return updated


def _integrity(raw, at):
    return {"algorithm": INTEGRITY_ALGORITHM, "digest": _digest(raw),
            "scope": "raw", "captured_at": at}


def rec_raw(raw):
    """The exact stored payload (truncated once, at capture)."""
    return raw[:RAW_CAP]


def _new_record(sid, index, finding, raw, seq, captured_at, actor, org_id,
                engine_status, execution_id=None):
    stored = rec_raw(raw)
    digest = _digest(stored)
    rec = {
        "id": f"evid:{sid}:ev:{seq}",
        "seq": seq,
        "session_id": sid,
        "engine": finding.get("source"),
        "engine_status": engine_status,
        "execution_id": execution_id,
        "source": finding.get("source"),
        "matched_at": finding.get("matched_at"),
        "raw": stored,
        "captured_at": captured_at,
        # Set on every re-observation of an unchanged payload so stale evidence can
        # be detected at the report boundary (capture time is intentionally stable).
        "last_observed_at": captured_at,
        "finding_id": finding_id(finding),
        "finding_ref": f"finding:{sid}:{index}",
        "case_ref": _case_ref(sid, index),
        # Source/system attribution. `actor` is the server-resolved session owner; the
        # AI never supplies this value.
        "actor": actor or "anonymous",
        "org_id": org_id,
        "provenance": {
            "source": finding.get("source"),
            "engine": finding.get("source"),
            "engine_status": engine_status,
            "execution_id": execution_id,
            "session_id": sid,
            "captured_at": captured_at,
            "last_observed_at": captured_at,
            "actor": actor or "anonymous",
            "org_id": org_id,
        },
        # A finding captured by an engine is not independently verified. Verification
        # state only moves through mark_verification() after a real verification run.
        "verification_state": UNVERIFIED,
        "verification": None,
        "integrity": _integrity(stored, captured_at),
        "custody": [],
    }
    rec["custody"] = [_custody_entry(GENESIS, 0, "captured", actor, captured_at, digest,
                                     detail=f"source={finding.get('source')}")]
    return rec


def capture_evidence(findings, sid, existing=None, seq=0, *, owner=None, org_id=None,
                     engine_statuses=None, execution_id=None):
    """Build the evidence records for the deduped findings list.

    - `existing`: previously captured records for the session, keyed by finding_id so a
      re-captured finding keeps its stable `evid:{sid}:ev:{seq}` id (monotonic seq is
      consumed only by genuinely new records - "stable once captured", §3.2).
    - Records are dropped with their findings; their seq numbers stay consumed so a
      removed record's deep link honestly reads "no longer present" (§7.5).
    - `owner`/`org_id` are server-resolved session attribution. They are never derived
      from client input.

    Returns `(records, seq_used, capped)` - pure, no session access.
    """
    # A foreign record is never reused, even if its finding_id matches. The old code
    # keyed only on finding_id and then overwrote session_id, which allowed a record
    # from another assessment to be laundered into this one with its verification
    # state intact. Binding is checked before any reuse.
    by_id = {r.get("finding_id"): r for r in (existing or [])
             if record_binding_valid(r, sid)}
    engine_statuses = engine_statuses if isinstance(engine_statuses, dict) else {}
    records = []
    seen = set()
    for i, f in enumerate(findings):
        raw = _evidence_of(f)
        if raw is None:
            continue
        fid = finding_id(f)
        if fid in seen:                      # dedupe-away duplicate -> no orphan record
            continue
        seen.add(fid)
        engine_status = engine_statuses.get(f.get("source"), "unrecorded")
        rec = by_id.get(fid)
        new_ref = f"finding:{sid}:{i}"
        if rec is None:
            rec = _new_record(sid, i, f, raw, seq, time.time(), owner, org_id,
                              engine_status, execution_id)
            seq += 1
        else:
            rec = dict(rec)
            old_execution_id = rec.get("execution_id")
            now = time.time()
            stored = rec_raw(raw)
            new_digest = _digest(stored)
            old_integrity = _as_dict(rec.get("integrity"))
            content_changed = old_integrity.get("digest") != new_digest
            ref_changed = rec.get("finding_ref") != new_ref
            rec.update({
                "session_id": sid,
                "matched_at": f.get("matched_at"),
                "finding_ref": new_ref,
                "case_ref": _case_ref(sid, i),
                "actor": rec.get("actor") or owner or "anonymous",
                "org_id": rec.get("org_id") or org_id,
                "engine_status": engine_status,
                "execution_id": execution_id,
            })
            provenance = dict(rec.get("provenance") or {})
            provenance["engine_status"] = engine_status
            provenance["execution_id"] = execution_id
            rec["provenance"] = provenance
            if content_changed or ref_changed:
                # New raw content OR a moved finding ref invalidates any prior
                # verification. A verification is bound to a specific observation and
                # finding, never to a mutable status field.
                rec["raw"] = stored
                rec["integrity"] = _integrity(stored, now)
                rec["verification_state"] = UNVERIFIED
                rec["verification"] = None
                rec["last_observed_at"] = now
                rec = _append_custody(
                    rec, "updated", owner, now, new_digest,
                    detail="raw payload changed" if content_changed
                    else "finding reference changed")
            elif execution_id and old_execution_id != execution_id:
                # Same bytes observed by a later execution: record re-observation so a
                # previous run's evidence is never presented as this run's fresh result.
                rec["last_observed_at"] = now
                rec = _append_custody(rec, "reobserved", owner, now, new_digest,
                                      detail=f"execution={execution_id}")
        records.append(rec)
    # Backend-accepted external observations (Local Agent results) are not derived from
    # the findings list, so they are preserved verbatim across re-derivation. Their ids
    # and seq numbers are already consumed from the same monotonic counter.
    records.extend(rec for rec in (existing or [])
                   if rec.get("external") and record_binding_valid(rec, sid))
    records.sort(key=lambda r: r.get("seq", 0))
    capped = len(records) > EVIDENCE_CAP
    if capped:
        records = records[-EVIDENCE_CAP:]
    return records, seq, capped


def _observation_raw(observation):
    """Canonical machine-evidence payload for one external observation, or None."""
    if not isinstance(observation, dict) or not observation:
        return None
    return json.dumps(observation, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def record_observation(session, observation, *, actor, org_id, source, at=None,
                       execution_id=None):
    """Append one backend-accepted external observation to a session's evidence index.

    External observations (for example a signed Local Agent result) are not derived from
    the findings list, so they are preserved verbatim across re-derivation. The backend -
    never the reporting agent - owns every semantic field: ``actor``/``org_id`` are the
    server-resolved session binding, ``source`` names the accepted producer, and the
    record always starts ``unverified``. The record consumes the same monotonic
    ``_evidence_seq`` counter as finding-derived records.

    Returns the created record, or ``None`` when the observation carries no machine
    evidence.
    """
    raw = _observation_raw(observation)
    if raw is None:
        return None
    at = time.time() if at is None else float(at)
    stored = rec_raw(raw)
    digest = _digest(stored)
    sid = session.sid
    actor = actor or "anonymous"
    # Counter read, id allocation and index append are one critical section. Without
    # this, concurrent observations can reuse the same evid id and lose one record.
    with _EVIDENCE_LOCK:
        idx = _as_dict(session.data.get("evidence"))
        existing = list(idx.get("evidence") or [])
        seq = _next_seq(session, existing)
        record = {
            "id": f"evid:{sid}:ev:{seq}",
            "seq": seq,
            "session_id": sid,
            "engine": source,
            "source": source,
            "execution_id": execution_id,
            "matched_at": observation.get("observed_at") or at,
            "raw": stored,
            "captured_at": at,
            "last_observed_at": at,
            "finding_id": None,
            "finding_ref": None,
            "case_ref": None,
            "actor": actor,
            "org_id": org_id,
            # Marks a record that is not derived from the findings list; capture_evidence
            # preserves these verbatim across re-derivation.
            "external": True,
            "provenance": {
                "source": source,
                "engine": source,
                "execution_id": execution_id,
                "session_id": sid,
                "captured_at": at,
                "last_observed_at": at,
                "actor": actor,
                "org_id": org_id,
            },
            "verification_state": UNVERIFIED,
            "verification": None,
            "integrity": _integrity(stored, at),
            "custody": [],
        }
        record["custody"] = [_custody_entry(GENESIS, 0, "captured", actor, at, digest,
                                            detail=f"external:{source}")]
        session.data["_evidence_seq"] = seq + 1
        records = list(existing)
        records.append(record)
        idx = dict(idx)
        idx["evidence"] = records
        session.data["evidence"] = idx
    return record


def verify_record(record):
    """True when the stored raw payload and the full custody chain are intact."""
    if not isinstance(record, dict):
        return False
    integrity = _as_dict(record.get("integrity"))
    if integrity.get("algorithm") != INTEGRITY_ALGORITHM:
        return False
    if integrity.get("digest") != _digest(record.get("raw")):
        return False
    return custody_chain_valid(record)


def _custody_linkage_valid(record):
    """Recompute custody hashes and prev-links, independent of the current payload.

    This is used before appending a new entry: the entry being added attests the *new*
    digest, so the previous entry cannot be expected to attest it yet.
    """
    if not isinstance(record, dict):
        return False
    custody = record.get("custody")
    if (not isinstance(custody, (list, tuple)) or not custody
            or any(not isinstance(entry, dict) for entry in custody)):
        return False
    previous = GENESIS
    for index, entry in enumerate(custody):
        if entry.get("seq") != index or entry.get("prev") != previous:
            return False
        body = {k: v for k, v in entry.items() if k != "hash"}
        expected = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
        if entry.get("hash") != expected:
            return False
        previous = entry["hash"]
    return True


def custody_chain_valid(record):
    """Recompute every custody entry hash and linkage, then bind the latest digest."""
    if not _custody_linkage_valid(record):
        return False
    custody = record.get("custody")
    # The latest custody entry must attest the currently stored payload.
    return custody[-1].get("digest") == _digest(record.get("raw"))


def mark_verification(records, finding_ref, state, actor=None, at=None, detail=None,
                      certificate_ref=None, certificate=None, sid=None):
    """Move one evidence record's verification state after a real verification run.

    Returns ``(records, updated_record)``; ``updated_record`` is ``None`` when no
    evidence record matches ``finding_ref`` (fail closed - never invent a record).
    Invalid states are rejected by raising ``ValueError``.

    Product callers MUST pass `certificate` and `sid`. A `verified` transition is
    rejected unless the certificate itself proves a completed re-scan and the stored
    claim is fingerprint-bound to that exact certificate and evidence payload.
    """
    if state not in VERIFICATION_STATES:
        raise ValueError(f"unknown verification state: {state}")
    cert_fp = _payload_fingerprint(certificate) if certificate is not None else None
    if state == "verified":
        if certificate is None or not certificate_supports_verification(certificate):
            raise ValueError("verification certificate does not prove a completed re-scan")
        if sid is not None and not certificate_ref:
            raise ValueError("verified evidence requires a certificate reference")
        if cert_fp is None:
            raise ValueError("verification certificate fingerprint is unavailable")
    at = time.time() if at is None else float(at)
    with _EVIDENCE_LOCK:
        out = []
        updated = None
        for rec in records or []:
            if (not isinstance(rec, dict) or rec.get("finding_ref") != finding_ref
                    or updated is not None
                    or (sid is not None and not record_binding_valid(rec, sid))):
                out.append(rec)
                continue
            rec = dict(rec)
            digest = _digest(rec.get("raw"))
            if state == "verified":
                if not verify_record(rec):
                    # Corrupt/tampered evidence cannot be promoted to verified.
                    out.append(rec)
                    continue
                evidence_fp = digest
            else:
                evidence_fp = None
            candidate = dict(rec)
            candidate["verification_state"] = state
            candidate["verification"] = {
                "state": state,
                "actor": actor or "anonymous",
                "at": at,
                "certificate_ref": certificate_ref,
                "certificate_bound": certificate is not None,
                "certificate_fingerprint": cert_fp,
                "evidence_fingerprint": evidence_fp,
                "detail": (str(detail)[:500] if detail else None),
            }
            candidate = _append_custody(candidate, "verification", actor, at, digest,
                                        detail=f"{state}:{certificate_ref or ''}".strip(":"))
            # If the custody chain was malformed, do not launder it into a trusted
            # verification transition. Leave the original record unchanged.
            if not verify_record(candidate) or candidate.get("verification_state") != state:
                out.append(rec)
                continue
            updated = candidate
            out.append(candidate)
        return out, updated


def evidence_for_session(session):
    """The full evidence index for a session (records + capped flag). Envelope is attached
    by the caller (aegis.reasoning.freshness) before storage, so the index records the
    snapshot versions it was derived from."""
    with _EVIDENCE_LOCK:
        findings = session.data.get("findings") or []
        existing = _as_dict(session.data.get("evidence")).get("evidence") or []
        try:
            seq = int(session.data.get("_evidence_seq") or 0)
        except (TypeError, ValueError):
            seq = _next_seq(session, existing)
        records, seq_used, capped = capture_evidence(
            findings, session.sid, existing, seq,
            owner=getattr(session, "owner", None),
            org_id=getattr(session, "org_id", None),
            engine_statuses=session.data.get("engines") or {},
            execution_id=getattr(getattr(session, "execution", None), "execution_id", None),
        )
        session.data["_evidence_seq"] = seq_used
        return {"evidence": records, "capped": capped}


def records_for_finding(evidence, finding_ref):
    """Forward mapping (§3.5): the evidence records attached to one finding ref."""
    return [r for r in (evidence or []) if r.get("finding_ref") == finding_ref]


def certificate_supports_verification(certificate):
    """True only for a certificate produced by a completed, successful re-scan."""
    if not isinstance(certificate, dict) or certificate.get("completed") is False \
            or certificate.get("verified") is False:
        return False
    if str(certificate.get("engine") or "").strip().lower() != "completed":
        return False
    status = str(certificate.get("status") or "").strip().lower()
    if not (status.startswith("pass") or status.startswith("partial")):
        return False
    results = certificate.get("results")
    if results is None:
        # Legacy certificates without a per-item diff cannot prove a specific item.
        return False
    return any(isinstance(r, dict) and r.get("resolved") is True for r in results)


def verification_claim_ok(record, sid=None, certificate=None):
    """Whether a stored verification state is backed by intact, bound evidence."""
    if not isinstance(record, dict) or not verify_record(record):
        return False
    if sid is not None and not record_binding_valid(record, sid):
        return False
    state = str(record.get("verification_state") or UNVERIFIED)
    if state not in VERIFICATION_STATES:
        return False
    if state == UNVERIFIED:
        return True
    verification = _as_dict(record.get("verification"))
    if not verification:
        return False
    if verification.get("state") != state or not verification.get("at"):
        return False
    custody = _as_dict_list(record.get("custody"))
    latest = custody[-1] if custody else {}
    if latest.get("event") != "verification":
        return False
    if state == "verified":
        if not verification.get("certificate_ref"):
            return False
        cert_fp = verification.get("certificate_fingerprint")
        evidence_fp = verification.get("evidence_fingerprint")
        if not isinstance(cert_fp, str) or not cert_fp:
            # Status-only or legacy-unbound verified claims are not trusted.
            return False
        if evidence_fp != _digest(record.get("raw")):
            return False
        if certificate is None:
            return False
        if not certificate_supports_verification(certificate):
            return False
        if _payload_fingerprint(certificate) != cert_fp:
            return False
    return True


def effective_verification_state(record, sid=None, certificate=None,
                                 latest_observation_at=None):
    """The state a consumer may rely on, downgrading unsupported claims honestly."""
    state = str((record or {}).get("verification_state") or UNVERIFIED)
    if not verification_claim_ok(record, sid=sid, certificate=certificate):
        return UNVERIFIED
    if _is_stale(record, latest_observation_at):
        return UNVERIFIED
    return state


def _is_stale(record, latest_observation_at=None):
    if latest_observation_at is None:
        return False
    observed = _as_dict(record).get("last_observed_at") \
        or _as_dict(record).get("captured_at")
    try:
        return float(observed or 0) < float(latest_observation_at)
    except (TypeError, ValueError):
        return True


def provenance_checks(record, sid=None, certificate=None, latest_observation_at=None):
    """Server-computed provenance verdict for one evidence record.

    Verification is deliberately computed here, next to `_canonical`/`_digest`, rather
    than in the client: a browser must never re-implement the hash serialization and
    then report its own result as authoritative. Read-only - the record is not mutated.
    """
    custody = _as_dict_list(_as_dict(record).get("custody"))
    integrity = _as_dict(_as_dict(record).get("integrity"))
    latest = custody[-1] if custody else {}
    binding_ok = record_binding_valid(record, sid) if sid is not None else (
        isinstance(record, dict) and bool(record.get("session_id"))
        and str(record.get("id") or "").startswith(
            f"evid:{record.get('session_id')}:ev:"))
    return {
        "integrity_ok": verify_record(record) is True,
        "custody_ok": custody_chain_valid(record) is True,
        "binding_ok": binding_ok,
        "claim_ok": verification_claim_ok(record, sid=sid, certificate=certificate),
        "effective_verification_state": effective_verification_state(
            record, sid=sid, certificate=certificate,
            latest_observation_at=latest_observation_at),
        "stale": _is_stale(record, latest_observation_at),
        "custody_entries": len(custody),
        "latest_event": latest.get("event"),
        "latest_actor": latest.get("actor"),
        "latest_at": latest.get("at"),
        "algorithm": integrity.get("algorithm"),
        "digest": integrity.get("digest"),
    }


def with_provenance_checks(records, sid=None, certificate=None,
                           latest_observation_at=None):
    """Copies of `records` annotated with a server-computed `provenance_check`.

    The stored records are left untouched; the annotation exists only for the read
    surface so a tampered payload is reported as tampered instead of silently trusted.
    """
    out = []
    for rec in records or []:
        annotated = dict(rec)
        annotated["provenance_check"] = provenance_checks(
            rec, sid=sid, certificate=certificate,
            latest_observation_at=latest_observation_at)
        out.append(annotated)
    return out


def trusted_findings(findings, sid, evidence_index=None, certificate=None,
                     latest_observation_at=None):
    """Report-boundary projection: never upgrade, and downgrade unsupported claims.

    Every returned finding is a copy. A finding may be reported as `verified` only when
    its own bound evidence record is intact, current, and backed by a completed
    verification certificate. Cross-session, hash-invalid, stale, or missing evidence
    is reported as `unverified` with an explicit `evidence_trust` reason.
    """
    records = ((evidence_index or {}).get("evidence") or []
               if isinstance(evidence_index, dict) else (evidence_index or []))
    by_ref = {}
    by_fid = {}
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if rec.get("finding_ref"):
            by_ref.setdefault(str(rec["finding_ref"]), []).append(rec)
        if rec.get("finding_id"):
            by_fid.setdefault(str(rec["finding_id"]), []).append(rec)

    out = []
    for i, raw in enumerate(findings or []):
        finding = dict(raw) if isinstance(raw, dict) else {"name": str(raw)}
        ref = f"finding:{sid}:{i}"
        matching = by_ref.get(ref) or by_fid.get(str(finding_id(finding))) or []
        bound = [r for r in matching if record_binding_valid(r, sid)]
        if not bound:
            reason = "cross_session" if matching else "missing"
        elif any(not verify_record(r) for r in bound):
            reason = "invalid_hash"
        elif _is_stale(bound[0], latest_observation_at) or any(
                _is_stale(r, latest_observation_at) for r in bound):
            reason = "stale"
        else:
            states = {effective_verification_state(
                r, sid=sid, certificate=certificate,
                latest_observation_at=latest_observation_at) for r in bound}
            reason = "verified" if states == {"verified"} else "unverified"
        state = "verified" if reason == "verified" else UNVERIFIED
        finding["verification_status"] = state
        finding["verification_state"] = state
        finding["evidence_trust"] = reason
        finding["evidence_refs"] = [r.get("id") for r in bound if r.get("id")]
        out.append(finding)
    return out
