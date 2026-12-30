"""OR-2F rendering design tokens (theme).

Centralized tokens for page geometry, typography, spacing and color. These are the
presentation layer's ONLY authority on look-and-feel. The design follows the approved AEGIS
design language (docs/product/11_DESIGN_LANGUAGE.md + 13_BRAND_GUIDELINES.md): premium,
restrained, calm authority, evidence-first, institutional. NOT dashboard/Canva/neon/Ocd.

Colors are the established AEGIS palette (report.py + design language §8). Typography uses
installed/open platform fonts with the same fallback strategy as the legacy generator so
Unicode (em dashes, bullets, arrows) renders in every viewer. The theme holds NO security
meaning; severity colors are carried as tokens only and applied in chip/label presentation.
"""
import sys
from dataclasses import dataclass, field
from pathlib import Path

from reportlab.lib import colors as _rl_colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm

# ---------------------------------------------------------------------------
# Page geometry — A4 PORTRAIT primary.
# ---------------------------------------------------------------------------
PAGE_W, PAGE_H = A4  # 595.28 x 841.89 pt

MARGIN_LEFT = 18 * mm      # ~51pt
MARGIN_RIGHT = 18 * mm
MARGIN_TOP = 22 * mm       # header lives above the top margin
MARGIN_BOTTOM = 22 * mm    # footer lives below the bottom margin
HEADER_BAND = 16 * mm      # reserved for the header strip above MARGIN_TOP
FOOTER_BAND = 14 * mm      # reserved for the footer strip below body bottom

BODY_LEFT = MARGIN_LEFT
BODY_RIGHT = PAGE_W - MARGIN_RIGHT
BODY_TOP = MARGIN_TOP
BODY_BOTTOM = PAGE_H - MARGIN_BOTTOM
BODY_WIDTH = BODY_RIGHT - BODY_LEFT


@dataclass(frozen=True)
class ColorTokens:
    ink: str = "#0B2239"
    ink_2: str = "#16334F"
    soft: str = "#EAF0F6"
    surface: str = "#FFFFFF"
    surface_alt: str = "#F4F7FA"
    dark: str = "#16222E"
    line: str = "#D8DEE6"
    text: str = "#16222E"
    text_2: str = "#5A6672"
    accent: str = "#C8102E"
    code_bg: str = "#F0F5F3"
    code_fg: str = "#0B3D2E"
    white: str = "#FFFFFF"
    success: str = "#2E7D32"
    warning: str = "#E67E00"
    error: str = "#B00020"
    neutral: str = "#5A6672"
    # Severity semantics (design language §8) - presentation chips/labels only.
    sev_critical: str = "#B00020"
    sev_high: str = "#E53935"
    sev_medium: str = "#E67E00"
    sev_low: str = "#B8860B"
    sev_info: str = "#5A6672"


COLORS = ColorTokens()

_SEVERITY_MAP = {
    "critical": COLORS.sev_critical,
    "high": COLORS.sev_high,
    "medium": COLORS.sev_medium,
    "low": COLORS.sev_low,
    "info": COLORS.sev_info,
}


def severity_color(severity):
    """Color token for a frozen severity label, or neutral for anything else. Presentational
    only - never a semantic decision."""
    return _SEVERITY_MAP.get((severity or "").strip().lower(), COLORS.neutral)


def _as_rl(hex_color):
    return _rl_colors.HexColor(hex_color)


def rl_color(token_name):
    """Access reportlab Color objects by theme token name (e.g. 'ink', 'text_2')."""
    return _as_rl(getattr(COLORS, token_name))


def rl_hex(hex_color):
    return _as_rl(hex_color)


# ---------------------------------------------------------------------------
# Typography tokens (pt). Explicit scale; few typefaces; robust fallback.
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FontFace:
    family: str
    bold: str
    italic: str
    bold_italic: str
    mono: str
    mono_bold: str


# Distinctively named families so this package never collides with the legacy report.py
# registrations (AXSans/AXMono).
FONT_SANS = "OR2FSans"
FONT_SANS_BOLD = "OR2FSans-Bold"
FONT_SANS_ITALIC = "OR2FSans-Italic"
FONT_SANS_BOLD_ITALIC = "OR2FSans-BoldItalic"
FONT_MONO = "OR2FMono"
FONT_MONO_BOLD = "OR2FMono-Bold"


def font_paths():
    """Locate installed/open TrueType fonts with robust fallback (mirrors the proven
    strategy used by the legacy generator). On win32 prefers the Arial + Consolas families;
    falls back to DejaVu shipped with matplotlib when platform fonts are missing."""
    if sys.platform == "win32":
        font_dirs = [Path("C:/Windows/Fonts")]
    elif sys.platform == "darwin":
        font_dirs = [Path("/System/Library/Fonts"), Path("/Library/Fonts"),
                     Path.home() / "Library" / "Fonts"]
    else:
        font_dirs = [Path("/usr/share/fonts"), Path("/usr/local/share/fonts"),
                     Path.home() / ".local" / "share" / "fonts"]
    candidates = {
        "sans": ["arial.ttf", "DejaVuSans.ttf"],
        "sans_bold": ["arialbd.ttf", "DejaVuSans-Bold.ttf"],
        "sans_italic": ["ariali.ttf", "DejaVuSans-Italic.ttf", "DejaVuSans.ttf"],
        "sans_bolditalic": ["arialbi.ttf", "DejaVuSans-Bold.ttf"],
        "mono": ["consola.ttf", "cour.ttf", "DejaVuSansMono.ttf"],
        "mono_bold": ["consolab.ttf", "cour.ttf", "DejaVuSansMono-Bold.ttf"],
    }
    found = {}
    for key, names in candidates.items():
        for n in names:
            for d in font_dirs:
                p = d / n
                if p.exists():
                    found[key] = str(p)
                    break
            if key in found:
                break
    if len(found) < 5:
        try:
            import matplotlib
            ttf = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
            extra = {
                "sans": "DejaVuSans.ttf",
                "sans_bold": "DejaVuSans-Bold.ttf",
                "sans_italic": "DejaVuSans-Oblique.ttf",
                "sans_bolditalic": "DejaVuSans-Bold.ttf",
                "mono": "DejaVuSansMono.ttf",
                "mono_bold": "DejaVuSansMono-Bold.ttf",
            }
            for key, name in extra.items():
                if key not in found and (ttf / name).exists():
                    found[key] = str(ttf / name)
        except Exception:
            pass
    return found


@dataclass(frozen=True)
class TypeScale:
    # (size_pt, leading_pt, family, weight)
    display: tuple = (26, 32, "sans", "bold")
    report_title: tuple = (20, 25, "sans", "bold")
    section_title: tuple = (15, 19, "sans", "bold")
    finding_title: tuple = (14.5, 18, "sans", "bold")
    block_title: tuple = (10.5, 14, "sans", "bold")
    body: tuple = (9.5, 13.6, "sans", "normal")
    eyebrow: tuple = (7.5, 11, "sans", "bold")
    discovery: tuple = (19, 25, "sans", "bold")
    state_line: tuple = (11.5, 15, "sans", "bold")
    caption: tuple = (8, 11, "sans", "normal")
    table: tuple = (8.5, 11, "sans", "normal")
    table_header: tuple = (8.5, 11, "sans", "bold")
    code: tuple = (8, 11, "mono", "normal")
    metadata: tuple = (8, 11, "sans", "normal")
    footnote: tuple = (7.5, 10, "sans", "normal")
    alias_mono: tuple = (7.5, 10, "mono", "normal")
    toc: tuple = (9, 12, "sans", "normal")


# ---------------------------------------------------------------------------
# Spacing tokens — base 3pt ≈ 4px grid per the design language's 4px base unit.
# ---------------------------------------------------------------------------
SPACE_XS = 3
SPACE_S = 6
SPACE_M = 9
SPACE_L = 13.5
SPACE_XL = 18


@dataclass(frozen=True)
class LayoutTokens:
    safe_left: float = BODY_LEFT
    safe_right: float = BODY_RIGHT
    safe_top: float = BODY_TOP
    safe_bottom: float = BODY_BOTTOM
    safe_width: float = BODY_WIDTH
    body_top: float = BODY_TOP
    body_bottom: float = BODY_BOTTOM
    header_band: float = HEADER_BAND
    footer_band: float = FOOTER_BAND
    page_w: float = PAGE_W
    page_h: float = PAGE_H
    section_gap: float = 14
    block_gap: float = 6
    cell_pad: float = 4
    table_cell_pad: float = 3.5
    code_indent: float = 10
    keep_with_next: bool = True


THEME = {
    "colors": COLORS,
    "type": TypeScale(),
    "spacing": LayoutTokens(),
}