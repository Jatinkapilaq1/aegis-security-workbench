"""OR-2B2 hermetic fixture capture adapter (docs/specs/visual_evidence_contract_v1.md).

The OR-2B2 gate (§0/§20) forbids turning this phase into a browser-automation project:
no executable browser runtime exists in the repository. This module is the deterministic,
hermetic capture adapter that a REAL browser capture boundary would call into later. It
renders two fixture pages as real PNG bytes:

- `visual_demo_page()`: the `/visual-demo` fixture page - AEGIS_VISUAL_PROOF_MARKER
  rendered visibly, plus a demo-user readout (never a secret).
- `redaction_demo_page()`: the redaction demo page - the SAME marker, an `API Token`
  field whose value is the FAKE_VISUAL_SECRET_X91 marker, and the token's screen
  rectangle (known UI geometry) so the capture adapters can deterministically redact it.

Both pages are pure functions of fixed layout constants: identical input always produces
identical bytes on this environment (deterministic, hermetic, no network, no browser).
The returned rectangles come from the layout itself (known DOM geometry), never from a
vision model - exactly the §10 redaction boundary.
"""
import io

from PIL import Image, ImageDraw, ImageFont

VISUAL_PROOF_MARKER = "AEGIS_VISUAL_PROOF_MARKER"
FAKE_VISUAL_SECRET_X91 = "FAKE_VISUAL_SECRET_X91"
DEMO_USER = "demo-user"

WIDTH = 1200
HEIGHT = 800

# Fixed layout slots (deterministic page geometry ↔ capture geometry).
_MARKER_ROW = 200
_TOKEN_ROW = 560
_USER_ROW = 430
_MARGIN_X = 80
_FIELD_START = 320     # x where field values begin
_TOKEN_Y0 = _TOKEN_ROW - 20
_TOKEN_Y1 = _TOKEN_ROW + 34


def _font(size=28):
    return ImageFont.load_default(size=size)


def _base_canvas():
    img = Image.new("RGB", (WIDTH, HEIGHT), (18, 22, 38))
    draw = ImageDraw.Draw(img)
    draw.rectangle([0, 0, WIDTH, 120], fill=(30, 78, 140))
    draw.rectangle([0, HEIGHT - 60, WIDTH, HEIGHT], fill=(26, 30, 48))
    return img, draw


def _draw_page(draw, token=None, show_token=True):
    draw.text((_MARGIN_X, _MARKER_ROW), VISUAL_PROOF_MARKER, fill=(0, 255, 120),
              font=_font(44))
    draw.rectangle([_MARGIN_X, _TOKEN_ROW, WIDTH - _MARGIN_X, _TOKEN_ROW + 2],
                   fill=(70, 76, 100))
    draw.text((_MARGIN_X, _USER_ROW), "Username", fill=(200, 205, 220), font=_font(30))
    draw.text((_FIELD_START, _USER_ROW), DEMO_USER, fill=(235, 238, 246), font=_font(30))
    draw.text((_MARGIN_X, _TOKEN_ROW), "API Token", fill=(200, 205, 220), font=_font(30))
    if show_token:
        draw.text((_FIELD_START, _TOKEN_ROW),
                  token if token is not None else FAKE_VISUAL_SECRET_X91,
                  fill=(252, 112, 112), font=_font(30))


def _token_rect():
    # Known UI geometry: the API-token field value's screen rectangle. Text pixels for
    # the value start at (_FIELD_START, _TOKEN_ROW); the rectangle fully covers the row
    # so a geometric redaction deterministically hides the value without a vision model.
    text_w = _font(30).getbbox(FAKE_VISUAL_SECRET_X91)[2]
    return {"x": _FIELD_START, "y": _TOKEN_Y0,
            "width": text_w + 24, "height": _TOKEN_Y1 - _TOKEN_Y0}


def visual_demo_page():
    """Render the `/visual-demo` fixture page (marker + benign username readout).
    Returns (png_bytes, geometry) where geometry exposes the page's known regions."""
    img, draw = _base_canvas()
    _draw_page(draw, show_token=False)
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue(), {"marker_rect": _MARGIN_X, "token_rect": None}


def redaction_demo_page():
    """Render the redaction demo page: marker + API Token field whose value is the
    FAKE_VISUAL_SECRET_X91 marker. Returns (png_bytes, geometry) with the token's
    known screen rectangle for deterministic redaction regions."""
    img, draw = _base_canvas()
    _draw_page(draw, token=FAKE_VISUAL_SECRET_X91, show_token=True)
    out = io.BytesIO()
    img.save(out, format="PNG")
    return out.getvalue(), {"marker_rect": _MARGIN_X, "token_rect": _token_rect()}


def demo_crop_box():
    """A deterministic crop box around the marker row (crop-lineage fixture geometry)."""
    return [_MARGIN_X - 16, _MARKER_ROW - 24, WIDTH - _MARGIN_X + 16, _TOKEN_Y0]


def demo_annotation_regions():
    """Deterministic annotation regions over the token field (annotation-lineage demo)."""
    r = _token_rect()
    return [r, {"x": _MARGIN_X, "y": _MARKER_ROW - 16, "width": 80,
                "height": _MARKER_ROW - 8}]