"""OR-2B2 Visual Evidence System (docs/specs/visual_evidence_contract_v1.md).

Distinct from OR-2B1 proof (the sanitized TRANSCRIPT of an execution) and OR-2A
investigation records (the STORY of the investigation): this additive layer preserves
CLIENT-USEFUL visual proof - material screenshots with closed provenance - so the
assessment can show *what the test actually looked like*.

Design rules (OR-2B2 brief §1-§32; mirrors OR-2B1/OR-2A):
- Additive only. Reuses the OR-1 ID grammar convention and the session's atomic JSON
  persistence. Never rewrites existing mechanisms.
- No browser automation (the OR-2B2 gate §0/§20): this module owns the record model,
  the deterministic image pipeline (validation / redaction / crop / annotation), the
  on-disk visual store, and the capture-truth + provenance-closure gates. A browser
  runtime, when one exists, produces raw screenshot bytes AT execution boundaries and
  calls `add()`; the hermetic fixture adapter (`visual_examples`) captures deterministic
  PNGs for testing. No execution authority is granted here.
- Screenshots are evidence, not decoration (§9). Materiality gate: only material states
  (visible exploit effect, privileged UI access, sensitive data exposure, authorization
  state, unexpected application state, browser security behavior, retest comparison)
  or an explicit operator override warrant capture; AI alone can never force it.
- Capture truth (§3/§5/§8): ACTUAL_SCREENSHOT requires real image bytes supplied by a
  capture boundary. SCREENSHOT_REQUEST / SCREENSHOT_PLACEHOLDER /
  REPORT_FIGURE_REFERENCE never carry bytes and are never client-promotable.
- Provenance closure (§6/§7/§17): a client-visible visual requires the exact
  TestRecord -> ResultRecord -> evidence closure in the SAME session, materiality
  warranted, and an intact stored artifact. A visual never borrows a test, result,
  proof, or evidence from elsewhere in the assessment.
- Bytes never in session JSON/events (§6/§7): image bytes live only in the visual
  store ({artifacts}/visual/{sid}/shot-{seq}.png). The ledger stores metadata:
  MIME, dimensions, sizes, SHA-256 content hashes. Raw and each redacted/cropped/
  annotated derivative are hashed SEPARATELY; a derivative hash never equals its raw.
- Redaction (§10): deterministic geometric regions from known UI/DOM geometry (never
  AI-vision as the boundary), stored as geometry ONLY (x/y/width/height) - original
  secret values are never persisted.
- Disclosure (§18/§22): the HTTP surface is metadata-only plus a client-derivative
  image endpoint that serves CLIENT_SAFE (the unredacted capture itself) or
  CLIENT_REDACTED (the redacted derivative) bytes - never the raw bytes of a redacted
  capture, never a SENSITIVE/INTERNAL record. No query flag grants internals.
- Feature-gated read surface (§26): additive persistence works regardless of
  FEATURE_VISUAL; the API read/resolve/image surface is gated (default off).
"""
import hashlib
import io
import os
import re
import time

from config import settings
from aegis.intel.investigation import DISCLOSURE_RESTRICTED, SOURCE, VISIBILITY

SCHEMA_VERSION = 1

# ---- session index key ----------------------------------------------------
INDEX_KEY = "visuals"

# ---- capture truth classes (§3/§5/§8) --------------------------------------
CAPTURE_TRUTHS = ("ACTUAL_SCREENSHOT", "SCREENSHOT_REQUEST", "SCREENSHOT_PLACEHOLDER",
                  "REPORT_FIGURE_REFERENCE")

# visual_type: objective (design intent) / subjective (operator or AI interpretation)
VISUAL_TYPES = ("objective", "subjective")

# ---- materiality gate (§9) -------------------------------------------------
MATERIAL_CAPTURE_REASONS = frozenset({
    "visible_exploit_effect",
    "privileged_ui_access",
    "sensitive_data_exposure",
    "authorization_state",
    "unexpected_application_state",
    "browser_security_behavior",
    "retest_comparison",
})

# Redaction classes that may be recorded (fixed, deterministic vocabulary).
REDACTION_CLASSES = ("api_token", "authorization_header", "cookie", "password", "pii")

# ---- deterministic limits (§28/§29) ---------------------------------------
MAX_VISUAL_BYTES = 5 * 1024 * 1024       # raw encoded-bytes cap
MAX_VISUAL_DIMENSION = 8192              # max width/height in px
MAX_VISUALS_PER_SESSION = 100            # session cap
MAX_CAPTION_LEN = 400
ALLOWED_FORMATS = ("PNG", "JPEG")
MIME_BY_FORMAT = {"PNG": "image/png", "JPEG": "image/jpeg"}

# Derivative kinds produced by the deterministic pipeline.
DERIVATIVE_KINDS = ("redacted", "cropped", "annotated")

# Captions are descriptive, never overclaiming (§13): a caption may only assert an
# outcome (exploited / vulnerable / compromised / critical) when the linked ResultRecord
# is positive. Static axiom enforced at add() time.
_CAPTION_CLAIM = re.compile(
    r"\b(exploited( successfully)?|is (now )?vulnerable|has been compromised|"
    r"0-?day (confirmed|confirmed!)|critical risk confirmed)\b", re.I)

_HTML_LIKE = (b"<!doctype", b"<html", b"<?xml", b"%pdf", b"<svg", b"<!--")


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


# =============================================================================
# Visual store (artifact bytes, {artifacts}/visual/{sid}/)
# =============================================================================
def visual_id(sid, seq):
    return f"visual:{sid}:shot:{seq}"


def raw_artifact_ref(sid, vid):
    return f"visual:{sid}:art:{_seq_of(vid)}:raw"


def derivative_artifact_ref(sid, vid, kind):
    return f"visual:{sid}:art:{_seq_of(vid)}:{kind}"


def _seq_of(vid):
    try:
        return int(vid.split("shot:")[-1])
    except (IndexError, ValueError):
        raise ValueError(f"invalid visual id {vid!r}")


def _store_root():
    return settings.PATHS["artifacts"] / "visual"


def image_path(sid, vid, kind="raw"):
    """Compute the on-disk artifact path for a visual. Session-scoped and traversal-safe:
    sid must be a plain token, seq is a validated integer, kind is fixed-vocabulary, and
    the resolved path is asserted to stay under the visual store root."""
    if kind not in ("raw",) + DERIVATIVE_KINDS:
        raise ValueError(f"invalid visual image kind {kind!r}")
    sids = str(sid)
    if not sids or sids in (".", "..") or any(ch in sids for ch in ("/", "\\", "..")):
        raise ValueError(f"invalid session id {sids!r} for visual path")
    stem = f"shot-{_seq_of(vid)}"
    name = f"{stem}.png" if kind == "raw" else f"{stem}.{kind}.png"
    root = _store_root().resolve()
    path = (root / sids / name).resolve()
    if not str(path).startswith(str(root)):
        raise ValueError(f"visual path escapes the visual store root: {path}")
    return path


def _write_atomic(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def visual_store_write(sid, vid, kind, data):
    """Persist one raw/derivative image atomically. Returns the path."""
    path = image_path(sid, vid, kind)
    _write_atomic(path, data)
    return path


def visual_store_read(sid, vid, kind):
    """Read stored image bytes; None when the artifact is absent (no fabrication)."""
    path = image_path(sid, vid, kind)
    if not path.exists():
        return None
    return path.read_bytes()


def visual_store_verify(sid, vid, kind, expected_sha256):
    data = visual_store_read(sid, vid, kind)
    return data is not None and _sha256(data) == expected_sha256


def visual_store_wipe(sid, vid=None):
    """Remove one visual's images or a whole session's visual directory (test/cleanup
    surface only; the product never deletes evidence)."""
    if vid is None:
        root = _store_root() / str(sid)
        if root.exists():
            for child in list(root.glob("*.png")) + list(root.glob("*.png.tmp")):
                child.unlink(missing_ok=True)
        return
    for kind in ("raw",) + DERIVATIVE_KINDS:
        path = image_path(sid, vid, kind)
        path.unlink(missing_ok=True)


# =============================================================================
# Deterministic image pipeline (validate / redact / crop / annotate)
# =============================================================================
def validate_image(data):
    """Validate real image bytes (never the filename/extension), returning a metadata
    dict or raising ValueError. Rejects: empty, oversized, HTML/SVG/PDF masquerade,
    malformed/undecodable, multi-frame, unsupported formats, and over-dimension images
    (§28/§29). """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("visual image bytes must be bytes")
    data = bytes(data)
    if not data:
        raise ValueError("visual image bytes are empty")
    if len(data) > MAX_VISUAL_BYTES:
        raise ValueError(f"visual image exceeds the {MAX_VISUAL_BYTES}-byte encoded cap")
    head = data[:64].lstrip().lower()
    for marker in _HTML_LIKE:
        if head.startswith(marker):
            raise ValueError("visual bytes masquerade as a non-image (HTML/SVG/PDF)")

    from PIL import Image
    try:
        probe = Image.open(io.BytesIO(data))
        probe.verify()
    except Exception as exc:  # noqa: BLE001 - any decode failure is a rejection
        raise ValueError(f"visual bytes are not a decodable image: {exc}")
    try:
        img = Image.open(io.BytesIO(data))
        fmt = (img.format or "").upper()
        if fmt not in ALLOWED_FORMATS:
            raise ValueError(
                f"unsupported visual image format {fmt!r}; allowed: "
                f"{', '.join(ALLOWED_FORMATS)}")
        if getattr(img, "n_frames", 1) > 1:
            raise ValueError("animated/multi-frame images are not supported as visuals")
        width, height = img.size
    except ValueError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"visual image failed to load: {exc}")

    if width <= 0 or height <= 0:
        raise ValueError("visual image has invalid dimensions")
    if max(width, height) > MAX_VISUAL_DIMENSION:
        raise ValueError(
            f"visual image exceeds the {MAX_VISUAL_DIMENSION}px dimension cap "
            f"({width}x{height})")
    return {
        "format": fmt,
        "mime_type": MIME_BY_FORMAT[fmt],
        "width": int(width),
        "height": int(height),
        "size": len(data),
        "sha256": _sha256(data),
    }


def _normalize_region(region):
    try:
        return {
            "x": int(region["x"]),
            "y": int(region["y"]),
            "width": int(region["width"]),
            "height": int(region["height"]),
        }
    except (KeyError, TypeError, ValueError):
        raise ValueError("redaction regions require x/y/width/height integers")


def redact_regions(data, regions):
    """Produce the redacted derivative: opaque fill over each deterministic region.
    Returns (derivative_bytes, normalized_regions). Pure geometry - the regions are
    known UI/DOM coordinates, never guessed by a vision model (§10)."""
    regions = [_normalize_region(r) for r in (regions or [])]
    info = validate_image(data)
    from PIL import Image, ImageDraw
    img = Image.open(io.BytesIO(data)).convert("RGB")
    draw = ImageDraw.Draw(img)
    for r in regions:
        if (r["x"] >= info["width"] or r["y"] >= info["height"]
                or r["width"] <= 0 or r["height"] <= 0):
            raise ValueError("redaction region lies outside the image bounds")
        draw.rectangle([r["x"], r["y"],
                        min(r["x"] + r["width"], info["width"]),
                        min(r["y"] + r["height"], info["height"])], fill=(0, 0, 0))
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue(), regions


def crop_image(data, box):
    """Produce the cropped derivative from a clamped box. Returns (bytes, box)."""
    x0, y0, x1, y1 = (int(v) for v in box)
    info = validate_image(data)
    from PIL import Image
    img = Image.open(io.BytesIO(data)).convert("RGB")
    w, h = img.size
    x0 = max(0, min(x0, w))
    x1 = max(x0, min(x1, w))
    y0 = max(0, min(y0, h))
    y1 = max(y0, min(y1, h))
    if x1 <= x0 or y1 <= y0:
        raise ValueError("crop box is empty after clamping to image bounds")
    cropped = img.crop((x0, y0, x1, y1))
    out = io.BytesIO()
    cropped.save(out, format="PNG")
    box = {"x0": x0, "y0": y0, "x1": x1, "y1": y1}
    return out.getvalue(), box


def annotate_image(data, regions):
    """Produce the annotated derivative: deterministic highlight rectangles + sequence
    numbers over a region list. Returns (bytes, regions)."""
    regions = [_normalize_region(r) for r in (regions or [])]
    validate_image(data)
    from PIL import Image, ImageDraw, ImageFont
    img = Image.open(io.BytesIO(data)).convert("RGB")
    draw = ImageDraw.Draw(img)
    try:
        font = ImageFont.load_default()
    except Exception:  # noqa: BLE001
        font = None
    for i, r in enumerate(regions, 1):
        draw.rectangle([r["x"], r["y"], r["x"] + r["width"], r["y"] + r["height"]],
                       fill=None, outline=(255, 0, 0), width=3)
        if font is not None:
            draw.text((r["x"], r["y"]), str(i), fill=(255, 0, 0), font=font)
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue(), regions


# =============================================================================
# Materiality gate (§9)
# =============================================================================
def should_capture_visual(capture_reason, operator_requested=False):
    """Whether capturing a screenshot is warranted, not decorative. Deterministic:

    - a material capture reason (visible exploit effect, privileged UI access, sensitive
      data exposure, authorization state, unexpected application state, browser security
      behavior, retest comparison) warrants capture; a screenshot taking a NON-material
      state (e.g. a run-of-the-mill HTTP 500) is not material proof and is gated off;
    - an explicit operator override warrants capture (the record's source must then be
      `operator-supplied` - enforced at add());
    - AI alone can never force capture (ai-proposed visuals are never client-promotable).

    Returns (warranted: bool, basis: str)."""
    reason = str(capture_reason or "").strip()
    if reason in MATERIAL_CAPTURE_REASONS:
        return True, f"material capture reason {reason!r}"
    if operator_requested:
        return True, "explicit operator-requested capture (source=operator-supplied)"
    if not reason:
        return False, "no capture reason supplied"
    return False, f"non-material capture reason {reason!r} without operator override"


# =============================================================================
# Record construction (§1/§3/§5)
# =============================================================================
def screenshot_record(sid, seq, **kw):
    """Build the base visual record. `capture_state` is the capture-truth class; the
    other required fields are asset / capture_reason / caption. ACTUAL_SCREENSHOT
    records get their image bytes at add() time via raw_bytes."""
    state = str(kw.get("capture_state") or "ACTUAL_SCREENSHOT").upper()
    if state not in CAPTURE_TRUTHS:
        raise ValueError(f"invalid capture_state {state!r}; expected one of "
                         f"{CAPTURE_TRUTHS}")
    visual_type = str(kw.get("visual_type") or "objective").lower()
    if visual_type not in VISUAL_TYPES:
        raise ValueError(f"invalid visual_type {visual_type!r}; expected one of "
                         f"{VISUAL_TYPES}")
    for field in ("asset", "capture_reason", "caption"):
        if not kw.get(field):
            raise ValueError(f"screenshot_record requires {field}")
    caption = str(kw["caption"]).strip()
    if len(caption) > MAX_CAPTION_LEN:
        raise ValueError(f"caption exceeds {MAX_CAPTION_LEN} characters")

    vid = visual_id(sid, seq)
    rec = {
        "record_id": vid,
        "visual_id": vid,
        "session_id": sid,
        "timestamp": kw.get("timestamp", time.time()),
        "record_type": "visual",
        "visual_type": visual_type,
        "capture_state": state,
        "capture_reason": str(kw["capture_reason"]).strip(),
        "asset": kw["asset"],
        "test_ref": kw.get("test_ref"),
        "result_ref": kw.get("result_ref"),
        "finding_refs": list(kw.get("finding_refs") or []),
        "evidence_refs": list(kw.get("evidence_refs") or []),
        "proof_refs": list(kw.get("proof_refs") or []),
        "source": kw.get("source", "deterministic"),
        "client_visibility": kw.get("client_visibility", "INTERNAL"),
        "schema_version": SCHEMA_VERSION,
        "created_at": kw.get("created_at", time.time()),
        "created_by": kw.get("created_by", "aegis"),
        "caption": caption,
        "materiality": {"warranted": False, "basis": ""},
        "redaction_state": {
            "redacted": False,
            "classes": sorted(set(str(c) for c
                                  in (kw.get("redaction_state") or {}).get("classes") or [])),
            "regions": list((kw.get("redaction_state") or {}).get("regions") or []),
            "regions_count": len((kw.get("redaction_state") or {}).get("regions") or []),
            "count": 0,
        },
        "context": {k: v for k, v in (kw.get("context") or {}).items()
                    if k in ("browser_url", "page_title", "viewport",
                             "selector_context", "captured_at")},
        "crop_metadata": kw.get("crop_metadata"),
        "annotation_metadata": kw.get("annotation_metadata"),
        "operator_override": bool(kw.get("operator_override", False)),
        "stored": False,
        "image": None,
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
# Session index (additive, session-scoped store; mirrors OR-2A/OR-2B1)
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


def _normalize_redaction(record, sid, vid):
    """Deterministic redaction-state normalization. A screenshot is redacted only when
    explicit geometric regions were supplied; classes must come from the fixed
    vocabulary; the original secret values are never stored."""
    red = record.get("redaction_state")
    if not isinstance(red, dict):
        red = {}
    regions = [r for r in (red.get("regions") or [])]
    normalized = [_normalize_region(r) for r in regions]
    classes = sorted(set(str(c) for c in (red.get("classes") or [])))
    for c in classes:
        if c not in REDACTION_CLASSES:
            raise ValueError(f"invalid redaction class {c!r}; expected one of "
                             f"{REDACTION_CLASSES}")
    record["redaction_state"] = {
        "redacted": bool(normalized),
        "classes": classes,
        "regions": normalized,
        "regions_count": len(normalized),
        "count": len(normalized),
    }


def _caption_outcome_ok(session, record):
    """Captions descriptive, never overclaiming (§13): a claim verb is allowed ONLY when
    the linked ResultRecord is positive (the outcome is proven by provenance, not by the
    caption itself)."""
    if not _CAPTION_CLAIM.search(record["caption"]):
        return True
    rref = record.get("result_ref")
    r = _resolve_in_session(session, rref) if rref else None
    return bool(r and r.get("record_type") == "result"
                and r.get("outcome") == "positive")


def add(session, record, raw_bytes=None):
    """Append one visual record to the session's durable store. Session binding is
    authoritative (re-keyed to session.sid + high-water seq). register the image
    artifacts atomically. Enforces capture-truth, materiality, redaction geometry,
    caption truth, and the per-session cap. Returns the visual_id."""
    sid = session.sid
    store = session.data.setdefault(INDEX_KEY, {"_seq": 0, "records": {}})
    seq = _next_seq(store)

    rec = dict(record)
    _validate_source(rec.get("source", "deterministic"))
    _validate_visibility(rec.get("client_visibility", "INTERNAL"))
    state = str(rec.get("capture_state") or "ACTUAL_SCREENSHOT").upper()
    if state not in CAPTURE_TRUTHS:
        raise ValueError(f"invalid capture_state {state!r}; expected one of "
                         f"{CAPTURE_TRUTHS}")

    # AI can never establish a material, closed screenshot (§9/§3).
    if rec.get("source") == "ai-proposed":
        rec["client_visibility"] = "INTERNAL"
        rec["demoted_reason"] = ("ai-proposed visual evidence can never be "
                                 "client-promotable")
    if rec.get("operator_override") and rec.get("source") != "operator-supplied":
        raise ValueError("operator_override requires source='operator-supplied'")

    # materiality gate (deterministic from capture_reason + operator override).
    warranted, basis = should_capture_visual(
        rec.get("capture_reason"),
        operator_requested=bool(rec.get("operator_override")))
    rec["materiality"] = {"warranted": warranted, "basis": basis}
    if not warranted and rec.get("client_visibility") in DISCLOSURE_RESTRICTED:
        rec["client_visibility"] = "INTERNAL"
        rec["demoted_reason"] = ("non-material capture without operator override; "
                                 "never client-promotable")

    if not _caption_outcome_ok(session, rec):
        raise ValueError("caption asserts an outcome not proven by the linked result "
                         "(captions cannot outrun evidence)")
    _normalize_redaction(rec, sid, visual_id(sid, seq))

    vid = visual_id(sid, seq)
    rec["record_id"] = vid
    rec["visual_id"] = vid
    rec["session_id"] = sid

    if len(store.get("records") or {}) >= MAX_VISUALS_PER_SESSION:
        raise ValueError(f"visual store is at its cap of {MAX_VISUALS_PER_SESSION} "
                         "records for this session")

    if state == "ACTUAL_SCREENSHOT":
        if raw_bytes is None:
            raise ValueError("ACTUAL_SCREENSHOT requires raw image bytes at capture")
        info = validate_image(raw_bytes)
        visual_store_write(sid, vid, "raw", raw_bytes)

        derivatives = {}
        regions = rec["redaction_state"]["regions"]
        if regions:
            deriv, _ = redact_regions(raw_bytes, regions)
            dinfo = validate_image(deriv)
            visual_store_write(sid, vid, "redacted", deriv)
            derivatives["redacted"] = {
                "kind": "redacted",
                "mime_type": dinfo["mime_type"],
                "width": dinfo["width"],
                "height": dinfo["height"],
                "size": dinfo["size"],
                "content_hash": dinfo["sha256"],
                "parent_content_hash": info["sha256"],
                "artifact_ref": derivative_artifact_ref(sid, vid, "redacted"),
            }
        if rec.get("crop_metadata"):
            box = rec["crop_metadata"].get("box")
            if not box:
                raise ValueError("crop_metadata requires a box")
            cb, used_box = crop_image(raw_bytes, box)
            ci = validate_image(cb)
            visual_store_write(sid, vid, "cropped", cb)
            rec["crop_metadata"] = {**rec["crop_metadata"], "box": used_box}
            derivatives["cropped"] = {
                "kind": "cropped",
                "mime_type": ci["mime_type"],
                "width": ci["width"],
                "height": ci["height"],
                "size": ci["size"],
                "content_hash": ci["sha256"],
                "parent_content_hash": info["sha256"],
                "artifact_ref": derivative_artifact_ref(sid, vid, "cropped"),
            }
        if rec.get("annotation_metadata"):
            boxes = rec["annotation_metadata"].get("boxes")
            if not boxes:
                raise ValueError("annotation_metadata requires boxes")
            ab, _ = annotate_image(raw_bytes, boxes)
            ai = validate_image(ab)
            visual_store_write(sid, vid, "annotated", ab)
            derivatives["annotated"] = {
                "kind": "annotated",
                "mime_type": ai["mime_type"],
                "width": ai["width"],
                "height": ai["height"],
                "size": ai["size"],
                "content_hash": ai["sha256"],
                "parent_content_hash": info["sha256"],
                "artifact_ref": derivative_artifact_ref(sid, vid, "annotated"),
            }

        rec["image"] = {
            "format": info["format"],
            "mime_type": info["mime_type"],
            "width": info["width"],
            "height": info["height"],
            "size": info["size"],
            "content_hash": info["sha256"],
            "artifact_ref": raw_artifact_ref(sid, vid),
            "derivatives": derivatives,
        }
        rec["stored"] = True
    else:
        if raw_bytes is not None:
            raise ValueError(f"{state} captures cannot carry image bytes")
        rec["image"] = None
        rec["stored"] = False
        if rec.get("client_visibility") in DISCLOSURE_RESTRICTED:
            rec["client_visibility"] = "INTERNAL"
            rec["demoted_reason"] = (f"{state} is not an actual screenshot; "
                                     "never client-promotable")

    store["_seq"] = seq + 1
    store.setdefault("records", {})[vid] = rec
    return vid


# =============================================================================
# Read / list / resolve
# =============================================================================
def read(session, vid):
    return _store(session)["records"].get(vid)


def list_by_session(session):
    store = _store(session)
    return sorted(store["records"].values(),
                  key=lambda r: r.get("timestamp", 0), reverse=True)


def resolve(session, vid):
    return _store(session)["records"].get(vid)


def sorted_record_ids(session):
    return sorted(_store(session)["records"].keys())


# =============================================================================
# PROVENANCE CLOSURE + effective visibility (§6/§7/§17)
# =============================================================================
def _resolve_in_session(session, rid):
    from aegis.intel import investigation as _inv
    return _inv._resolve_in_session(session, rid)


def _resolve_proof(session, pref):
    from aegis.intel import proof as _proof
    return _proof.resolve(session, pref)


def _evidence_ok(session, refs):
    from aegis.intel import investigation as _inv
    for ref in refs or []:
        hit = _inv.resolve(session, ref)
        if hit is None or hit.get("kind") != "evidence":
            return False
    return True


def _result_discharges_negative(session, record):
    """A visual with no evidence may still close when its linked ResultRecord honestly
    recorded tested_not_observed (e.g. an after-fix shot proving the problem is gone)."""
    rref = record.get("result_ref")
    r = _resolve_in_session(session, rref) if rref else None
    return bool(r and r.get("record_type") == "result"
                and r.get("outcome") == "tested_not_observed")


def _image_artifact_present(session, record):
    if not record.get("stored"):
        return False
    img = record.get("image") or {}
    raw = visual_store_read(record["session_id"], record["visual_id"], "raw")
    return raw is not None and _sha256(raw) == img.get("content_hash")


def _redacted_derivative_present(session, record):
    red = (record.get("image") or {}).get("derivatives", {}).get("redacted")
    if not red:
        return False
    data = visual_store_read(record["session_id"], record["visual_id"], "redacted")
    return data is not None and _sha256(data) == red.get("content_hash")


def visual_grounding_ok(session, record):
    """Positive, no-borrowing grounding for a client-visible visual:
       visual -> test_ref -> completed TestRecord -> result_ref -> ResultRecord whose
       test_ref is THIS visual's test_ref -> evidence_refs (resolving) OR the honest
       tested_not_observed discharge, PLUS materiality warranted AND the stored artifact
       present and intact (hash-verified). A visual never borrows a test/result/evidence
       from elsewhere in the assessment. Only ACTUAL_SCREENSHOT can ever close."""
    if record.get("capture_state") != "ACTUAL_SCREENSHOT":
        return False
    if not (record.get("materiality") or {}).get("warranted"):
        return False
    if not _image_artifact_present(session, record):
        return False
    ev = list(record.get("evidence_refs") or [])
    evidence_present = bool(ev) and _evidence_ok(session, ev)
    discharge = _result_discharges_negative(session, record)
    if not evidence_present and not discharge:
        return False
    tid = record.get("test_ref")
    t = _resolve_in_session(session, tid) if tid else None
    if tid and not (t and t.get("record_type") == "test"
                    and t.get("status") == "completed"):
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
    for pref in record.get("proof_refs") or []:
        if _resolve_proof(session, pref) is None:
            return False
    return bool(evidence_present or discharge)


def effective_visibility(session, record):
    """Authoritative disclosure policy. DISCLOSURE_RESTRICTED visuals surface only with
    positive closure + a redaction state consistent with the claimed visibility;
    everything else demotes to INTERNAL. INTERNAL/NEVER_REPORT are unchanged."""
    desired = record.get("client_visibility", "INTERNAL")
    if desired not in DISCLOSURE_RESTRICTED:
        return desired
    if not visual_grounding_ok(session, record):
        return "INTERNAL"
    red = record.get("redaction_state") or {}
    if desired == "CLIENT_SAFE":
        if red.get("redacted"):
            return "INTERNAL"      # claimed safe yet required redaction -> inconsistent
        return "CLIENT_SAFE"
    if not red.get("redacted"):
        return "INTERNAL"          # redaction claimed but no geometric regions
    if not _redacted_derivative_present(session, record):
        return "INTERNAL"          # redacted derivative missing -> cannot promote
    return desired


def client_view(session, record):
    """Client-safe derivative (§18): only CLIENT_SAFE / CLIENT_REDACTED with positive
    closure surface; INTERNAL/SENSITIVE/NEVER_REPORT, demoted records, and operator
    artifact paths/refs are hidden (fail closed). SHA-256 hashes, sizes, dimensions,
    MIME, redaction geometry, and captions remain (client-verifiable metadata)."""
    desired = record.get("client_visibility", "INTERNAL")
    if desired not in ("CLIENT_SAFE", "CLIENT_REDACTED"):
        return None
    eff = effective_visibility(session, record)
    if eff != desired:
        return None

    def _public(thing):
        if isinstance(thing, dict):
            return {k: _public(v) for k, v in thing.items()
                    if k not in ("artifact_ref", "artifact_path", "created_by",
                                 "operator_override")}
        if isinstance(thing, list):
            return [_public(v) for v in thing]
        return thing

    out = _public({k: v for k, v in record.items()
                   if k not in ("artifact_ref", "artifact_path", "created_by",
                                "operator_override")})
    img = record.get("image") or {}
    deriv_out = {}
    for kk, dv in (img.get("derivatives") or {}).items():
        deriv_out[kk] = {x: y for x, y in dv.items() if x != "artifact_ref"}
    out["image"] = {k: v for k, v in img.items()
                    if k not in ("artifact_ref", "artifact_path")}
    out["image"]["derivatives"] = deriv_out
    out["effective_visibility"] = eff
    out["_client"] = True
    return out


def client_image_bytes(session, record):
    """The exact bytes the client may receive for a promotable visual (§18/§22):
    - CLIENT_SAFE: the capture itself (nothing was redacted, so the raw image is the
      client-safe artifact), hash-verified against the ledger;
    - CLIENT_REDACTED: the redacted derivative only, hash-verified - the raw bytes of a
      redacted capture are never reachable;
    - anything else: None (fail closed).
    Returns (bytes, mime_type) or None."""
    view = client_view(session, record)
    if view is None:
        return None
    eff = view["effective_visibility"]
    if eff == "CLIENT_SAFE":
        data = visual_store_read(record["session_id"], record["visual_id"], "raw")
        img = record.get("image") or {}
        if data is None or _sha256(data) != img.get("content_hash"):
            return None
        return bytes(data), img.get("mime_type", "image/png")
    if eff == "CLIENT_REDACTED":
        deriv = (record.get("image") or {}).get("derivatives", {}).get("redacted")
        data = visual_store_read(record["session_id"], record["visual_id"], "redacted")
        if deriv is None or data is None or _sha256(data) != deriv.get("content_hash"):
            return None
        return bytes(data), deriv.get("mime_type", "image/png")
    return None