"""Design system for BinaryLens PDF reports: colours, type, and safe text.

Every piece of analysis text is untrusted. ``rich_text`` is the only route from a
raw value to ReportLab paragraph markup: it strips control characters, escapes
markup, and switches to a fallback font for characters the body font lacks.
"""

import logging
import unicodedata
from functools import lru_cache
from html import escape
from pathlib import Path
from typing import Any, cast

import reportlab
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

logger = logging.getLogger(__name__)
_metrics = cast(Any, pdfmetrics)

# --- Page geometry -----------------------------------------------------------
PAGE_WIDTH, PAGE_HEIGHT = A4
MARGIN = 18 * mm
TOP_MARGIN = 25 * mm
BOTTOM_MARGIN = 20 * mm
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN

# --- Colour tokens -----------------------------------------------------------
NAVY = colors.HexColor("#0B1F3A")
NAVY_SOFT = colors.HexColor("#17335C")
BLUE = colors.HexColor("#1F5FBF")
BLUE_LIGHT = colors.HexColor("#8DB4EC")
BLUE_TINT = colors.HexColor("#EEF4FC")
INK = colors.HexColor("#1B2736")
MUTED = colors.HexColor("#54657A")
LINE = colors.HexColor("#D5DDE7")
TRACK = colors.HexColor("#E6EBF2")
PANEL = colors.HexColor("#F5F8FB")
WHITE = colors.white

# tone -> (strong colour, background tint)
TONES: dict[str, tuple[colors.Color, colors.Color]] = {
    "critical": (colors.HexColor("#8E1230"), colors.HexColor("#FBECEF")),
    "high": (colors.HexColor("#BF3B14"), colors.HexColor("#FDF0EA")),
    "medium": (colors.HexColor("#96650A"), colors.HexColor("#FCF5E4")),
    "low": (colors.HexColor("#1F5FBF"), colors.HexColor("#EEF4FC")),
    "neutral": (colors.HexColor("#54657A"), colors.HexColor("#F1F4F8")),
    "good": (colors.HexColor("#1B7346"), colors.HexColor("#EAF6EF")),
}
SEVERITY_TONE = {
    "Critical": "critical",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Informational": "neutral",
}

# --- Fonts -------------------------------------------------------------------
BODY = "Helvetica"
BOLD = "Helvetica-Bold"
ITALIC = "Helvetica-Oblique"

_REPORTLAB_FONTS = Path(reportlab.__file__).resolve().parent / "fonts"
_WINDOWS_FONTS = Path("C:/Windows/Fonts")
_LINUX_FONTS = Path("/usr/share/fonts")
_MONO_CANDIDATES = (
    _WINDOWS_FONTS / "consola.ttf",
    _LINUX_FONTS / "truetype/dejavu/DejaVuSansMono.ttf",
    _LINUX_FONTS / "truetype/liberation/LiberationMono-Regular.ttf",
    _LINUX_FONTS / "dejavu/DejaVuSansMono.ttf",
)
# Consulted in order, and only loaded when a report contains a character that the
# built-in fonts cannot draw. Vera ships with ReportLab, so one always exists.
_FALLBACK_CANDIDATES = (
    _REPORTLAB_FONTS / "Vera.ttf",
    _WINDOWS_FONTS / "segoeui.ttf",
    _LINUX_FONTS / "truetype/dejavu/DejaVuSans.ttf",
    _LINUX_FONTS / "dejavu/DejaVuSans.ttf",
    Path("/Library/Fonts/Arial Unicode.ttf"),
    _WINDOWS_FONTS / "seguisym.ttf",
    _WINDOWS_FONTS / "msyh.ttc",
    _WINDOWS_FONTS / "malgun.ttf",
    _WINDOWS_FONTS / "Nirmala.ttf",
    _WINDOWS_FONTS / "Nirmala.ttc",
)


def _register(name: str, path: Path) -> bool:
    try:
        if not path.is_file():
            return False
        _metrics.registerFont(TTFont(name, str(path)))
        return True
    except Exception:
        logger.warning("Report font %s could not be loaded.", path.name)
        return False


def _select_mono() -> str:
    for path in _MONO_CANDIDATES:
        if _register("BinaryLensMono", path):
            return "BinaryLensMono"
    return "Courier"


MONO = _select_mono()


@lru_cache(maxsize=None)
def _fallback_font(index: int) -> tuple[str, frozenset[int]] | None:
    name = f"BinaryLensFallback{index}"
    if not _register(name, _FALLBACK_CANDIDATES[index]):
        return None
    face = _metrics.getFont(name).face
    return name, frozenset(face.charToGlyph)


@lru_cache(maxsize=8_192)
def _font_for(character: str, base_font: str) -> str | None:
    """Return the font able to draw a character, or None when no font can."""
    if base_font == "BinaryLensMono":
        if ord(character) in _metrics.getFont(base_font).face.charToGlyph:
            return base_font
    else:
        try:
            character.encode("cp1252")
            return base_font
        except UnicodeEncodeError:
            pass
    for index in range(len(_FALLBACK_CANDIDATES)):
        fallback = _fallback_font(index)
        if fallback is not None and ord(character) in fallback[1]:
            return fallback[0]
    return None


def clean_text(value: object) -> str:
    """Normalize any value to text without control or direction-override characters."""
    if value is None:
        return "Not available"
    text = value if isinstance(value, str) else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    output: list[str] = []
    for character in text:
        category = unicodedata.category(character)
        if character == "\n":
            output.append(character)
        elif category == "Cs":
            output.append(f"\\u{ord(character):04x}")
        elif category == "Cf":
            # Bidirectional overrides can make a filename display misleadingly.
            output.append(f"\\u{ord(character):04x}")
        elif category != "Cc":
            output.append(character)
    return "".join(output)


def limit_text(value: object, maximum: int) -> str:
    """Shorten text and always say so."""
    text = clean_text(value)
    return text if len(text) <= maximum else text[:maximum].rstrip() + " [shortened]"


def rich_text(value: object, base_font: str = BODY) -> str:
    """Escape untrusted text and mark runs that need a fallback font."""
    output: list[str] = []
    run: list[str] = []
    run_font = base_font

    def flush() -> None:
        if run:
            chunk = escape("".join(run)).replace("\n", "<br/>")
            output.append(
                chunk
                if run_font == base_font
                else f'<font name="{run_font}">{chunk}</font>'
            )
            run.clear()

    for character in clean_text(value):
        font = base_font if character == "\n" else _font_for(character, base_font)
        glyphs = character
        if font is None:
            codepoint = ord(character)
            glyphs = f"\\u{codepoint:04x}" if codepoint <= 0xFFFF else f"\\U{codepoint:08x}"
            font = base_font
        if font != run_font:
            flush()
            run_font = font
        run.append(glyphs)
    flush()
    return "".join(output)


def fit_text(value: object, font: str, size: float, width: float) -> str:
    """Shorten canvas-drawn text to a width, replacing glyphs the font lacks."""
    text = "".join(
        character if _font_for(character, font) == font else "?"
        for character in clean_text(value).replace("\n", " ")
    )
    if _metrics.stringWidth(text, font, size) <= width:
        return text
    while text and _metrics.stringWidth(text + "...", font, size) > width:
        text = text[:-1]
    return text + "..."


def text_width(text: str, font: str, size: float) -> float:
    return float(_metrics.stringWidth(text, font, size))


# --- Paragraph styles --------------------------------------------------------
def _style(name: str, size: float, leading: float, **overrides: Any) -> ParagraphStyle:
    options: dict[str, Any] = {
        "fontName": BODY,
        "textColor": INK,
        "splitLongWords": 1,
        "allowWidows": 0,
        "allowOrphans": 0,
    }
    options.update(overrides)
    return ParagraphStyle(
        f"BinaryLens-{name}", fontSize=size, leading=leading, **options
    )


STYLES: dict[str, ParagraphStyle] = {
    "section_title": _style("section_title", 21, 25, fontName=BOLD, textColor=NAVY),
    "section_number": _style("section_number", 9, 12, fontName=BOLD, textColor=BLUE),
    "lead": _style("lead", 10.5, 15.5, textColor=MUTED, spaceAfter=8),
    "h2": _style(
        "h2", 13, 17, fontName=BOLD, textColor=NAVY,
        spaceBefore=13, spaceAfter=5, keepWithNext=1,
    ),
    "h3": _style(
        "h3", 10, 13.5, fontName=BOLD, textColor=BLUE,
        spaceBefore=6, spaceAfter=3, keepWithNext=1,
    ),
    "body": _style("body", 9.5, 14, spaceAfter=6),
    "bullet": _style("bullet", 9.5, 14, leftIndent=12, bulletIndent=1, spaceAfter=4),
    "note": _style("note", 8.3, 11.8, textColor=MUTED, spaceAfter=6),
    "cell": _style("cell", 8.5, 11.8),
    "cell_bold": _style("cell_bold", 8.5, 11.8, fontName=BOLD),
    "cell_muted": _style("cell_muted", 8.3, 11.5, textColor=MUTED),
    "cell_mono": _style("cell_mono", 7.8, 10.8, fontName=MONO),
    "cell_right": _style("cell_right", 8.5, 11.8, alignment=TA_RIGHT),
    "table_header": _style("table_header", 8.2, 11, fontName=BOLD, textColor=WHITE),
    "label": _style("label", 7.4, 10, fontName=BOLD, textColor=MUTED, spaceAfter=1.5),
    "card_title": _style("card_title", 11.5, 15, fontName=BOLD, textColor=NAVY),
    "code": _style("code", 7.6, 10.4, fontName=MONO),
    "tile_label": _style("tile_label", 8, 10.5, textColor=MUTED, alignment=TA_CENTER),
    "toc": _style("toc", 10.5, 23, textColor=INK),
    "verdict": _style("verdict", 17, 21, fontName=BOLD, textColor=NAVY),
}
