"""Artifact registry (docs/product/19_ARTIFACT_ARCHITECTURE.md, proposal §5.5,
Architectural Correction #1 - Addition #4).

Append-only, versioned artifacts beside the conversation. Lifecycle:
proposed -> generating -> ready -> (versioned | archived). Monotonic version per
(session, type); retention keeps the last RETENTION per (session, type) plus anything a
message explicitly pinned. Reports live in reports/ and are indexed by reference, never
duplicated.

Every artifact is self-describing (a *manifest*): id, type, title, summary, origin
(provider/mode that created it), version, created_at, references, permissions, preview,
download and render. The manifest is what viewers/consumers address - future viewers
become trivial because the artifact carries its own contract.
"""
import hashlib
import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path

from config import settings
from aegis import ui
from aegis.storage.confined import authorize_product_write

# type name -> default file extension (None = reference-only, e.g. reports)
ARTIFACT_TYPES = {
    "risk_dashboard": "json",
    "attack_path": "json",
    "compliance_matrix": "json",
    "compliance_audit_pack": "json",
    "executive_summary": "json",
    "fix_plan": "json",
    "verification_certificate": "json",
    "evidence_index": "json",
    "attack_graph": "json",
    "remediation_board": "json",
    "report": None,
}

# Default titles/summaries/origins/renderers per type (self-description defaults so even
# legacy artifacts produce a full manifest). Renderer ids are consumed by frontends.
ARTIFACT_META = {
    "risk_dashboard": {
        "title": "Risk assessment",
        "summary": "Quantified risk: breach probability, expected loss, severity mix.",
        "origin": {"provider": "reasoning.risk", "mode": "assess"},
        "render": "metrics",
    },
    "attack_path": {
        "title": "Attack path",
        "summary": "Chained steps from entry point to impact, with demonstration.",
        "origin": {"provider": "attack_path", "mode": "compute"},
        "render": "chain",
    },
    "compliance_matrix": {
        "title": "Compliance matrix",
        "summary": ("Findings candidate-mapped to ISO 27001 / SOC 2 / GDPR controls "
                    "by keyword. No control was assessed and no evidence was "
                    "consulted, so every status is UNVERIFIED; the mapping "
                    "limitation is carried on each row."),
        "origin": {"provider": "compliance", "mode": "map"},
        "render": "matrix",
    },
    "compliance_audit_pack": {
        "title": "Compliance audit pack",
        "summary": ("Audit-ready export of the engagement's in-scope controls, each "
                    "row's status re-derived from this session's committed records. "
                    "Not an attestation and not a verdict; the pack's own "
                    "limitations travel with it."),
        "origin": {"provider": "compliance", "mode": "export"},
        "render": "matrix",
    },
    "executive_summary": {
        "title": "Executive summary",
        "summary": "Board/executive narrative for the assessment.",
        "origin": {"provider": "personas", "mode": "summarize"},
        "render": "markdown",
    },
    "fix_plan": {
        "title": "Fix plan",
        "summary": "Ordered remediation steps and commands for the top findings.",
        "origin": {"provider": "fixes", "mode": "generate"},
        "render": "fix_plan",
    },
    "verification_certificate": {
        "title": "Verification certificate",
        "summary": "Before/after result of the fix-it-then-prove-it loop.",
        "origin": {"provider": "fixes", "mode": "verify"},
        "render": "certificate",
    },
    "evidence_index": {
        "title": "Evidence index",
        "summary": "Verbatim engine evidence records mapped to findings.",
        "origin": {"provider": "intel.evidence", "mode": "capture"},
        "render": "evidence",
    },
    "attack_graph": {
        "title": "Attack graph",
        "summary": "Deterministic projection of findings, evidence and the attack path.",
        "origin": {"provider": "reasoning.graph", "mode": "investigate"},
        "render": "graph",
    },
    "remediation_board": {
        "title": "Remediation board",
        "summary": "Per-finding remediation status: open / in progress / fixed / verified.",
        "origin": {"provider": "fixes", "mode": "track"},
        "render": "remediation",
    },
    "report": {
        "title": "Audit report",
        "summary": "Professional audit report (PDF/DOCX/XLSX).",
        "origin": {"provider": "reporting", "mode": "generate"},
        "render": "report",
    },
}

RETENTION = 5


def _safe_component(value):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(value))


def _artifact_file(root, rec):
    """Resolve a payload path from registry data with all components sanitized.

    Registry records are durable input, not trusted paths. A tampered sid/type/version
    must never escape the configured artifacts root, including via sibling-prefix names.
    """
    atype = str(rec.get("type") or "")
    if atype not in ARTIFACT_TYPES:
        raise ValueError(f"unknown artifact type: {atype}")
    ext = ARTIFACT_TYPES[atype]
    if not ext:
        raise ValueError(f"artifact type is reference-only: {atype}")
    try:
        version = int(rec.get("version"))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid artifact version") from exc
    return (Path(root) / _safe_component(rec.get("sid") or "")
            / _safe_component(atype) / f"v{version}.{ext}")


def _contained(candidate, base):
    """True only when candidate is inside base (no sibling-prefix tricks)."""
    base_resolved = Path(base).resolve()
    candidate_resolved = Path(candidate).resolve()
    try:
        candidate_resolved.relative_to(base_resolved)
    except ValueError:
        return False
    return True


def artifact_id(sid, atype, version):
    return f"{sid}:{atype}:v{version}"


def _content_hash(payload):
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def content_hash(payload):
    """Producer-facing fingerprint for artifact payloads.

    Artifacts are only hash-verified when the producer records the hash at creation.
    Exposing the same canonical digest used by ``payload_integrity`` lets producers
    record it without duplicating the canonicalization rule.
    """
    return _content_hash(payload)


class ArtifactRegistry:
    def __init__(self, root=None):
        self.root = Path(root) if root else (settings.PATHS.get("artifacts")
                                             or settings.PATHS["root"] / "data" / "artifacts")
        self.registry_path = self.root / "registry.json"
        self._lock = threading.Lock()
        self._data = {"version": 1, "artifacts": {}}
        self._load()

    # ---- persistence ----
    def _load(self):
        """Load the registry (PR-4 storage contract v1, SR-3).

        Missing index -> empty registry (informational). Corrupt index -> rebuild from
        payload files, never a silent reset. Valid index -> boot integrity check that
        warns on missing payloads and orphan payload files (never silent loss)."""
        try:
            loaded = json.loads(self.registry_path.read_text(encoding="utf-8"))
            if (not isinstance(loaded, dict)
                    or not isinstance(loaded.get("artifacts"), dict)
                    or any(not isinstance(v, dict)
                           for v in loaded["artifacts"].values())):
                raise json.JSONDecodeError("registry shape is not an object map",
                                           self.registry_path.read_text(encoding="utf-8"), 0)
            self._data = loaded
            self._data.setdefault("version", 1)
            self._integrity_check()
        except json.JSONDecodeError:
            ui.warn(f"storage: corrupt artifact registry {self.registry_path} - "
                    f"rebuilding the index from payload files (SR-3)")
            self._data = self._rebuild()
        except OSError:
            ui.info(f"storage: no artifact registry at {self.registry_path} - "
                    f"starting empty")
            self._data = {"version": 1, "artifacts": {}}

    def _rebuild(self):
        """Rebuild the index from payload files: data/artifacts/{sid}/{type}/v{n}.{ext}.
        Stray files (.tmp, registry.json, non-matching names) are skipped. Rebuilt records
        carry the same defaults `manifest()` applies to legacy records, so recovered
        artifacts ship complete manifests."""
        self.root.mkdir(parents=True, exist_ok=True)
        artifacts = {}
        for sid_dir in sorted(self.root.iterdir()):
            if not sid_dir.is_dir():
                continue
            sid = sid_dir.name
            for type_dir in sorted(sid_dir.iterdir()):
                if not type_dir.is_dir() or type_dir.name not in ARTIFACT_TYPES:
                    continue
                atype = type_dir.name
                ext = ARTIFACT_TYPES[atype]
                if ext is None:
                    continue
                meta = ARTIFACT_META.get(atype, {})
                for f in sorted(type_dir.iterdir()):
                    m = re.match(rf"^v(\d+)\.({re.escape(ext)})$", f.name)
                    if not m or not f.is_file():
                        continue
                    version = int(m.group(1))
                    st = f.stat()
                    aid = artifact_id(sid, atype, version)
                    artifacts[aid] = {
                        "id": aid, "sid": sid, "type": atype, "version": version,
                        "status": "ready", "created_at": st.st_mtime,
                        "updated_at": st.st_mtime, "ext": ext, "pinned": False,
                        "title": meta.get("title"), "summary": meta.get("summary"),
                        "origin": meta.get("origin"), "author": "aegis",
                        "references": [],
                    }
        return {"version": 1, "artifacts": artifacts}

    def _integrity_check(self):
        """Boot integrity check (SR-3): warn on `ready` records whose payload file is
        missing (the record stays listed; load_payload returns None) and on orphan
        payload files (left unindexed). Nothing is dropped without being reported."""
        self.root.mkdir(parents=True, exist_ok=True)
        indexed = set(self._data.get("artifacts", {}))
        for aid, rec in self._data.get("artifacts", {}).items():
            if rec.get("status") != "ready" or rec.get("reference") or not rec.get("ext"):
                continue
            try:
                p = _artifact_file(self.root, rec)
            except ValueError:
                ui.warn(f"storage: artifact {aid} has unsafe path components - "
                        f"record kept but not resolved (SR-3)")
                continue
            if not p.exists():
                ui.warn(f"storage: artifact payload missing for {aid} ({p}) - "
                        f"record kept in the manifest (SR-3)")
        for sid_dir in sorted(self.root.iterdir()):
            if not sid_dir.is_dir():
                continue
            for type_dir in sorted(sid_dir.iterdir()):
                if not type_dir.is_dir() or type_dir.name not in ARTIFACT_TYPES:
                    continue
                atype = type_dir.name
                ext = ARTIFACT_TYPES[atype]
                if ext is None:
                    continue
                for f in sorted(type_dir.iterdir()):
                    m = re.match(rf"^v(\d+)\.({re.escape(ext)})$", f.name)
                    if not m or not f.is_file():
                        continue
                    aid = artifact_id(sid_dir.name, atype, int(m.group(1)))
                    if aid not in indexed:
                        ui.warn(f"storage: orphan payload file {f} has no registry "
                                f"record - left unindexed (SR-3)")

    def _save(self):
        # S8/S7-B06: registry replacement stays inside the artifacts root.
        self.registry_path = authorize_product_write(
            self.registry_path,
            roots=(self.root.resolve(strict=False),))
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive temp name avoids clobbering/symlink-following a predictable
        # registry.json.tmp while preserving atomic replace.
        fd, tmp_name = tempfile.mkstemp(prefix="registry.json.", suffix=".tmp",
                                        dir=str(self.registry_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(self._data, ensure_ascii=False,
                                        separators=(",", ":")))
            Path(tmp_name).replace(self.registry_path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    # ---- lifecycle ----
    def _next_version(self, sid, atype):
        return 1 + max((a["version"] for a in self._data["artifacts"].values()
                        if a["sid"] == sid and a["type"] == atype), default=0)

    def start(self, sid, atype, title=None, summary=None, origin=None, author="aegis",
              content_hash=None):
        """Create a generating record and reserve its version. Returns the record.

        CR4-B: `author` is the producing participant for the artifact (participant
        contract §7, D6) — set at creation from the turn that produced the artifact.
        Default `aegis`; additive on the record and manifest. `content_hash` is an
        optional producer-supplied fingerprint of the payload content."""
        if atype not in ARTIFACT_TYPES:
            raise ValueError(f"unknown artifact type: {atype}")
        with self._lock:
            version = self._next_version(sid, atype)
            aid = artifact_id(sid, atype, version)
            meta = ARTIFACT_META.get(atype, {})
            rec = {"id": aid, "sid": sid, "type": atype, "version": version,
                   "status": "generating", "created_at": time.time(),
                   "updated_at": time.time(), "ext": ARTIFACT_TYPES[atype],
                   "pinned": False, "title": title or meta.get("title"),
                   "summary": summary or meta.get("summary"),
                   "origin": origin or meta.get("origin"),
                   "author": author or "aegis",
                   "references": []}
            if content_hash is not None:
                rec["content_hash"] = content_hash
            self._data["artifacts"][aid] = rec
            self._save()
        return dict(rec)

    def ready(self, aid, payload=None, reference=None, text=None, references=None,
              content_hash=None):
        """Mark an artifact ready. `reference` (a reports/ path) indexes by reference
        instead of copying a payload; `payload` is written to data/artifacts/.

        The payload is written FIRST, under the registry lock: a record only becomes
        `ready` once its content is durably on disk. A write failure marks the record
        `error` and raises, so a manifest never claims content that does not exist."""
        with self._lock:
            rec = self._data["artifacts"].get(aid)
            if not rec:
                raise KeyError(aid)
            if rec.get("status") not in ("generating", "error"):
                raise ValueError(
                    f"artifact {aid} is {rec.get('status')}; only generating/error "
                    "records may become ready")
            if reference is None and payload is not None:
                try:
                    self._write_payload(rec, payload)
                except Exception as exc:
                    rec["status"] = "error"
                    rec["error"] = f"payload write failed: {exc}"
                    rec["updated_at"] = time.time()
                    self._save()
                    raise
            if reference is not None:
                rec["reference"] = reference
            if text is not None:
                rec["text"] = text
            if references:
                rec["references"] = list(references)
            if content_hash is not None:
                rec["content_hash"] = content_hash
            rec["status"] = "ready"
            rec["updated_at"] = time.time()
            self._save()
        return dict(rec)

    def create(self, sid, atype, payload=None, reference=None, text=None, title=None,
               summary=None, origin=None, references=None, author="aegis",
               content_hash=None):
        rec = self.start(sid, atype, title=title, summary=summary, origin=origin,
                         author=author, content_hash=content_hash)
        return self.ready(rec["id"], payload=payload, reference=reference, text=text,
                          references=references, content_hash=content_hash)

    def fail(self, aid, error=None):
        with self._lock:
            rec = self._data["artifacts"].get(aid)
            if rec:
                rec["status"] = "error"
                if error is not None:
                    rec["error"] = error
                rec["updated_at"] = time.time()
                self._save()

    def _write_payload(self, rec, payload):
        target = _artifact_file(self.root, rec)
        target.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: a torn payload never lands under the final name. The unique
        # staging name avoids clobbering a concurrent writer; the rebuild/integrity
        # scans skip non-matching (.tmp) names.
        fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", suffix=".tmp",
                                        dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, ensure_ascii=False,
                                        separators=(",", ":")))
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    # ---- reads ----
    def get(self, aid):
        with self._lock:
            rec = self._data["artifacts"].get(aid)
            return dict(rec) if rec else None

    def list_for(self, sid):
        with self._lock:
            arts = [dict(a) for a in self._data["artifacts"].values() if a["sid"] == sid]
        return sorted(arts, key=lambda a: (a["type"], a["version"]))

    def latest(self, sid, atype):
        arts = [a for a in self.list_for(sid) if a["type"] == atype]
        return arts[-1] if arts else None

    def load_payload(self, aid):
        rec = self.get(aid)
        if not rec:
            return None
        if rec.get("reference"):
            return {"reference": rec["reference"], "text": rec.get("text")}
        try:
            p = _artifact_file(self.root, rec)
            return json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError, json.JSONDecodeError):
            return None

    def payload_integrity(self, aid):
        """`ok`, `unrecorded`, `invalid` or `unavailable` for a stored payload hash.

        A manifest can advertise a content_hash; consumers need the verdict, not just
        the advertised value, before treating an artifact as trustworthy.
        """
        rec = self.get(aid)
        if not rec or not rec.get("content_hash"):
            return "unrecorded"
        if rec.get("reference"):
            return "unrecorded"          # reference artifacts carry no local payload
        payload = self.load_payload(aid)
        if payload is None:
            return "unavailable"
        return "ok" if _content_hash(payload) == rec["content_hash"] else "invalid"

    # ---- manifest (self-describing artifact, Addition #4) ----
    def manifest(self, aid):
        """The self-describing artifact record: id, type, title, summary, origin,
        version, created_at, references, permissions, preview, download, render.

        Fills defaults for legacy records so every artifact - old or new - ships a
        complete manifest. `download` is the serving URL; `preview` is a short, safe
        text extract; `render` names the viewer the frontend should use."""
        rec = self.get(aid)
        if not rec:
            return None
        meta = ARTIFACT_META.get(rec["type"], {})
        title = rec.get("title") or meta.get("title") or rec["type"]
        summary = (rec.get("summary") or meta.get("summary")
                   or (rec.get("text") or "")[:180])
        origin = rec.get("origin") or meta.get("origin")
        references = list(rec.get("references") or [])
        has_file = bool(rec.get("reference") or rec.get("ext"))
        permissions = {"download": has_file, "render": True}
        preview = (rec.get("text") or "")[:200]
        if not preview:
            payload = self.load_payload(aid)
            preview = _preview_of(payload)
        payload_integrity = self.payload_integrity(aid)
        return {
            "id": aid,
            "sid": rec.get("sid"),
            "type": rec["type"],
            "title": title,
            "summary": summary,
            "origin": origin,
            "version": rec.get("version"),
            "created_at": rec.get("created_at"),
            "status": rec.get("status"),
            "pinned": bool(rec.get("pinned")),
            "references": references,
            "author": rec.get("author") or "aegis",
            "permissions": permissions,
            "preview": preview,
            "download": f"/api/artifacts/{aid}" if has_file else None,
            "render": meta.get("render") or "generic",
            "text": rec.get("text"),
            # Additive integrity metadata (None for legacy records): lets a consumer
            # verify payload integrity and see why an unchanged re-derivation reused
            # a version instead of minting a duplicate.
            "content_hash": rec.get("content_hash"),
            "content_hash_valid": payload_integrity == "ok",
            "payload_integrity": payload_integrity,
        }

    def manifests(self, sids=None):
        """Manifests for a session (or all sessions), newest artifact first."""
        with self._lock:
            recs = list(self._data["artifacts"].values())
        if sids:
            recs = [a for a in recs if a["sid"] in set(sids)]
        return [self.manifest(a["id"]) for a in
                sorted(recs, key=lambda a: (a["created_at"], a["version"]), reverse=True)]

    # ---- pinning / retention ----
    def pin(self, aid):
        with self._lock:
            rec = self._data["artifacts"].get(aid)
            if rec:
                rec["pinned"] = True
                self._save()

    def is_pinned(self, aid):
        rec = self.get(aid)
        return bool(rec and rec.get("pinned"))

    def prune(self, sid=None):
        """Drop artifacts beyond retention (last RETENTION per session+type), unless
        pinned. Pinned artifacts are exempt from pruning."""
        with self._lock:
            dropped = []
            keys = self._data["artifacts"].keys()
            by_key = {}
            for aid in list(keys):
                a = self._data["artifacts"][aid]
                if sid is not None and a["sid"] != sid:
                    continue
                by_key.setdefault((a["sid"], a["type"]), []).append(a)
            for key, arts in by_key.items():
                arts.sort(key=lambda a: a["version"])
                for a in arts[:-RETENTION]:
                    if not a.get("pinned"):
                        dropped.append(a)
            kept = []
            for a in dropped:
                rec = self._data["artifacts"].get(a["id"])
                if rec and not rec.get("reference"):
                    try:
                        _artifact_file(self.root, rec).unlink()
                    except (ValueError, OSError) as exc:
                        # Never lose the manifest while the payload still exists.
                        ui.warn(f"storage: retained artifact {a['id']} after payload "
                                f"delete failure ({type(exc).__name__})")
                        kept.append(a["id"])
                        continue
                self._data["artifacts"].pop(a["id"], None)
            dropped = [a for a in dropped if a["id"] not in kept]
            if dropped:
                self._save()
        return [a["id"] for a in dropped]

    # ---- serving (traversal-guarded) ----
    def serve_path(self, aid):
        rec = self.get(aid)
        if not rec:
            return None
        if rec.get("reference"):
            base = Path(settings.PATHS["reports"])
            candidate = base / Path(str(rec["reference"])).name
            if _contained(candidate, base) and candidate.exists():
                return candidate
            return None
        try:
            candidate = _artifact_file(self.root, rec)
        except ValueError:
            return None
        if _contained(candidate, self.root) and candidate.exists():
            return candidate
        return None

    # ---- ref resolution for the response contract ----
    def resolve_ref(self, sid, ref):
        """Resolve a short ref like 'attack_path:v1' or 'artifact:<sid>:<type>:v<n>'
        against a session's artifacts. Returns an artifact record or None."""
        if ref.startswith("artifact:"):
            aid = ref.split(":", 1)[1]
            rec = self.get(aid)
            if not rec or rec.get("sid") != sid or rec.get("status") != "ready":
                return None
            return rec
        parts = ref.split(":")
        if len(parts) == 2:
            atype, ver = parts
            if atype in ARTIFACT_TYPES and ver.startswith("v"):
                rec = self.latest(sid, atype)
                if rec and rec["version"] == int(ver[1:]):
                    return rec
        return None


def _preview_of(payload):
    """Short, safe text preview of an artifact payload for the manifest."""
    if payload is None:
        return ""
    if isinstance(payload, dict):
        if payload.get("narrative"):
            return str(payload["narrative"])[:200]
        if payload.get("summary"):
            return str(payload["summary"])[:200]
        text = ", ".join(f"{k}: {v}" for k, v in list(payload.items())[:4])
        return text[:200]
    if isinstance(payload, list):
        return f"{len(payload)} items - " + ", ".join(
            str(p)[:60] for p in payload[:3])[:200]
    return str(payload)[:200]


REGISTRY = ArtifactRegistry()
