"""Reusable ReportLab building blocks: badges, charts, cards, and tables."""

import re
from collections.abc import Sequence
from typing import Any, cast

from reportlab.lib import colors
from reportlab.platypus import (
    CondPageBreak,
    Flowable,
    KeepTogether,
    LongTable,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from app.services.report_generation import theme
from app.services.report_generation.theme import (
    BLUE,
    BLUE_LIGHT,
    BLUE_TINT,
    BODY,
    BOLD,
    BOTTOM_MARGIN,
    CONTENT_WIDTH,
    INK,
    LINE,
    MONO,
    MUTED,
    NAVY,
    PAGE_HEIGHT,
    PANEL,
    STYLES,
    TONES,
    TOP_MARGIN,
    TRACK,
    WHITE,
    fit_text,
    limit_text,
    rich_text,
    text_width,
)

_FULL_HEIGHT = PAGE_HEIGHT - TOP_MARGIN - BOTTOM_MARGIN
SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
_FLUSH = [
    ("LEFTPADDING", (0, 0), (-1, -1), 0),
    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
    ("TOPPADDING", (0, 0), (-1, -1), 0),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ("VALIGN", (0, 0), (-1, -1), "TOP"),
]


# --- Text --------------------------------------------------------------------
def para(value: object, style: str = "body") -> Paragraph:
    """Build a paragraph from untrusted text."""
    paragraph_style = STYLES[style]
    return Paragraph(
        rich_text(value, cast(Any, paragraph_style).fontName) or "&#160;",
        paragraph_style,
    )


def markup(value: str, style: str = "body") -> Paragraph:
    """Build a paragraph from markup whose dynamic parts were already escaped."""
    return Paragraph(value, STYLES[style])


def bullets(values: Sequence[object]) -> list[Any]:
    return [
        Paragraph(rich_text(value), STYLES["bullet"], bulletText="\u2022")
        for value in values
    ]


# --- Section headings ----------------------------------------------------------
class SectionHeading(Flowable):
    """Numbered section title that also feeds the contents page and bookmarks."""

    keepWithNext = 1

    def __init__(self, number: int, title: str) -> None:
        super().__init__()
        self.number = number
        self.title = title
        self.key = f"section-{number}"
        self.spaceBefore = 20

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        self.width = availWidth
        return availWidth, 46

    def draw(self) -> None:
        canvas = self.canv
        canvas.setFillColor(BLUE)
        canvas.roundRect(0, 12, 28, 28, 4, stroke=0, fill=1)
        canvas.setFillColor(WHITE)
        canvas.setFont(BOLD, 14)
        canvas.drawCentredString(14, 21, str(self.number))
        canvas.setFillColor(NAVY)
        canvas.setFont(BOLD, 20)
        canvas.drawString(39, 19, self.title)
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.8)
        canvas.line(0, 4, self.width, 4)


# --- Badges --------------------------------------------------------------------
class StatusBadge(Flowable):
    """Status shown by shape, colour and word, so it survives greyscale printing."""

    def __init__(self, label: str, tone: str, width: float | None = None) -> None:
        super().__init__()
        self.label = label
        self.tone = tone
        self._fixed = width

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        natural = text_width(self.label, BOLD, 8) + 26
        self.width = min(self._fixed or natural, availWidth)
        return self.width, 15

    def draw(self) -> None:
        canvas = self.canv
        strong, tint = TONES[self.tone]
        canvas.setFillColor(tint)
        canvas.setStrokeColor(strong)
        canvas.setLineWidth(0.6)
        canvas.roundRect(0, 0, self.width, 15, 4, stroke=1, fill=1)
        self._icon(canvas, 10, 7.5, strong)
        canvas.setFillColor(strong)
        canvas.setFont(BOLD, 8)
        canvas.drawString(19, 4.8, fit_text(self.label, BOLD, 8, self.width - 22))

    def _icon(self, canvas: Any, x: float, y: float, strong: colors.Color) -> None:
        canvas.setFillColor(strong)
        canvas.setStrokeColor(WHITE)
        canvas.setLineWidth(1.1)
        if self.tone == "medium":
            path = canvas.beginPath()
            path.moveTo(x, y + 4.6)
            path.lineTo(x + 5, y - 4)
            path.lineTo(x - 5, y - 4)
            path.close()
            canvas.drawPath(path, stroke=0, fill=1)
            canvas.line(x, y + 1.8, x, y - 0.9)
            canvas.setFillColor(WHITE)
            canvas.circle(x, y - 2.6, 0.6, stroke=0, fill=1)
            return
        canvas.circle(x, y, 4.6, stroke=0, fill=1)
        if self.tone == "good":
            canvas.lines([(x - 2.1, y, x - 0.5, y - 1.8), (x - 0.5, y - 1.8, x + 2.3, y + 1.9)])
        elif self.tone in ("critical", "high"):
            canvas.lines([(x - 1.8, y - 1.8, x + 1.8, y + 1.8), (x - 1.8, y + 1.8, x + 1.8, y - 1.8)])
        else:
            canvas.line(x - 2.2, y, x + 2.2, y)


class SeverityPill(Flowable):
    """Solid severity label using the exact Module 5 severity word."""

    def __init__(self, severity: str) -> None:
        super().__init__()
        self.severity = severity

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        self.width = text_width(self.severity, BOLD, 8) + 14
        return self.width, 15

    def draw(self) -> None:
        canvas = self.canv
        canvas.setFillColor(TONES[theme.SEVERITY_TONE.get(self.severity, "neutral")][0])
        canvas.roundRect(0, 0, self.width, 15, 4, stroke=0, fill=1)
        canvas.setFillColor(WHITE)
        canvas.setFont(BOLD, 8)
        canvas.drawString(7, 4.8, self.severity)


# --- Charts --------------------------------------------------------------------
class RiskScale(Flowable):
    """Five ordered steps with the Module 5 classification highlighted."""

    def __init__(self, risk: str | None) -> None:
        super().__init__()
        self.risk = risk

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        self.width = availWidth
        return availWidth, 34

    def draw(self) -> None:
        canvas = self.canv
        steps = tuple(reversed(SEVERITIES))
        gap = 3.0
        step_width = (self.width - gap * (len(steps) - 1)) / len(steps)
        for index, step in enumerate(steps):
            x = index * (step_width + gap)
            active = step == self.risk
            strong = TONES[theme.SEVERITY_TONE[step]][0]
            canvas.setFillColor(strong if active else TRACK)
            canvas.roundRect(x, 6, step_width, 18, 3, stroke=0, fill=1)
            canvas.setFillColor(WHITE if active else MUTED)
            canvas.setFont(BOLD if active else BODY, 8)
            canvas.drawCentredString(x + step_width / 2, 12.2, step)
            if active:
                canvas.setFillColor(strong)
                middle = x + step_width / 2
                path = canvas.beginPath()
                path.moveTo(middle - 4, 32)
                path.lineTo(middle + 4, 32)
                path.lineTo(middle, 26.5)
                path.close()
                canvas.drawPath(path, stroke=0, fill=1)


class SeverityBars(Flowable):
    """Horizontal count bars in fixed severity order, including zero rows."""

    ROW = 21

    def __init__(self, counts: dict[str, int]) -> None:
        super().__init__()
        self.counts = counts

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        self.width = availWidth
        return availWidth, self.ROW * len(SEVERITIES)

    def draw(self) -> None:
        canvas = self.canv
        left = 74.0
        plot = self.width - left - 26
        largest = max([1, *self.counts.values()])
        for index, severity in enumerate(SEVERITIES):
            y = self.ROW * (len(SEVERITIES) - 1 - index) + 5
            count = self.counts.get(severity, 0)
            canvas.setFont(BODY, 8.5)
            canvas.setFillColor(INK)
            canvas.drawString(0, y + 2.2, severity)
            canvas.setFillColor(TRACK)
            canvas.roundRect(left, y, plot, 10, 2, stroke=0, fill=1)
            if count:
                canvas.setFillColor(TONES[theme.SEVERITY_TONE[severity]][0])
                canvas.roundRect(
                    left, y, max(5, plot * count / largest), 10, 2, stroke=0, fill=1
                )
            canvas.setFillColor(INK)
            canvas.setFont(BOLD, 9)
            canvas.drawRightString(self.width, y + 1.8, str(count))


class EntropyChart(Flowable):
    """Section entropy on the fixed 0-8 scale with Module 5's review threshold."""

    ROW = 17
    TOP = 18
    AXIS = 30

    def __init__(self, rows: Sequence[tuple[str, float]], threshold: float) -> None:
        super().__init__()
        self.rows = list(rows)
        self.threshold = threshold

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        self.width = availWidth
        return availWidth, self.TOP + self.ROW * len(self.rows) + self.AXIS

    def draw(self) -> None:
        canvas = self.canv
        left, right = 104.0, 34.0
        plot = self.width - left - right
        bottom = float(self.AXIS)
        top = bottom + self.ROW * len(self.rows)
        canvas.setLineWidth(0.5)
        canvas.setFont(BODY, 7.5)
        for tick in range(0, 9, 2):
            x = left + plot * tick / 8
            canvas.setStrokeColor(LINE)
            canvas.line(x, bottom, x, top)
            canvas.setFillColor(MUTED)
            canvas.drawCentredString(x, bottom - 10, str(tick))
        canvas.drawString(left, bottom - 22, "Uniform, repetitive")
        canvas.drawRightString(left + plot, bottom - 22, "Dense, random-looking")
        canvas.drawCentredString(left + plot / 2, bottom - 22, "Entropy (bits per byte)")
        for index, (name, value) in enumerate(self.rows):
            y = top - self.ROW * (index + 1) + 4
            high = value >= self.threshold
            canvas.setFillColor(INK)
            canvas.setFont(MONO, 7.8)
            canvas.drawRightString(left - 7, y + 1.8, fit_text(name, MONO, 7.8, left - 10))
            canvas.setFillColor(TONES["medium"][0] if high else BLUE)
            width = plot * max(0.0, min(8.0, value)) / 8
            if width > 0:
                canvas.roundRect(left, y, max(width, 1.5), 9, min(2, width / 2), stroke=0, fill=1)
            canvas.setFillColor(INK)
            canvas.setFont(BOLD if high else BODY, 8)
            canvas.drawRightString(self.width, y + 1.6, f"{value:.2f}")
        x = left + plot * self.threshold / 8
        canvas.setStrokeColor(TONES["medium"][0])
        canvas.setLineWidth(1)
        canvas.setDash(3, 2)
        canvas.line(x, bottom, x, top + 3)
        canvas.setDash()
        canvas.setFillColor(TONES["medium"][0])
        canvas.setFont(BOLD, 7.5)
        canvas.drawRightString(
            left + plot, top + 7, f"Review line: {self.threshold:g}"
        )


class ConfidenceBar(Flowable):
    """Module 5 confidence on its 0-100 scale."""

    def __init__(self, confidence: int) -> None:
        super().__init__()
        self.confidence = confidence

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        self.width = min(availWidth, 100)
        return self.width, 12

    def draw(self) -> None:
        canvas = self.canv
        bar = self.width - 32
        canvas.setFillColor(TRACK)
        canvas.roundRect(0, 2.5, bar, 6, 2, stroke=0, fill=1)
        canvas.setFillColor(BLUE)
        if self.confidence > 0:
            canvas.roundRect(0, 2.5, max(4, bar * self.confidence / 100), 6, 2, stroke=0, fill=1)
        canvas.setFillColor(INK)
        canvas.setFont(BOLD, 8.5)
        canvas.drawString(bar + 6, 2.4, f"{self.confidence}%")


class Fingerprint(Flowable):
    """Cover motif: each square is one hexadecimal digit of the file's SHA-256."""

    def __init__(self, sha256: str, size: float = 11, gap: float = 2.4) -> None:
        super().__init__()
        self.digits = [int(digit, 16) for digit in sha256 if digit in "0123456789abcdef"]
        self.size, self.gap = size, gap

    def wrap(self, availWidth: float, availHeight: float) -> tuple[float, float]:
        return 8 * (self.size + self.gap), 8 * (self.size + self.gap)

    def draw(self) -> None:
        pitch = self.size + self.gap
        for index, value in enumerate(self.digits[:64]):
            column, row = index % 8, index // 8
            self.canv.setFillColor(
                colors.linearlyInterpolatedColor(theme.NAVY_SOFT, BLUE_LIGHT, 0, 15, value)
            )
            self.canv.roundRect(
                column * pitch, (7 - row) * pitch, self.size, self.size, 1.6, stroke=0, fill=1
            )


# --- Containers ----------------------------------------------------------------
def callout(
    title: str | None,
    content: Sequence[Any] | str,
    tone: str = "low",
    width: float = CONTENT_WIDTH,
) -> Table:
    """Tinted box with a coloured edge."""
    strong, tint = TONES[tone]
    body: list[Any] = [para(content, "body")] if isinstance(content, str) else list(content)
    if title:
        body.insert(0, para(title, "card_title"))
        body.insert(1, Spacer(1, 3))
    return Table(
        [[body]],
        colWidths=[width],
        hAlign="LEFT",
        spaceBefore=4,
        spaceAfter=10,
        style=TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), tint),
                ("LINEBEFORE", (0, 0), (0, -1), 3, strong),
                ("LEFTPADDING", (0, 0), (-1, -1), 13),
                ("RIGHTPADDING", (0, 0), (-1, -1), 11),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        ),
    )


def tiles(items: Sequence[tuple[str, str, str]]) -> Table:
    """Row of headline numbers given as (value, label, tone)."""
    gap = 6.0
    width = (CONTENT_WIDTH - gap * (len(items) - 1)) / len(items)
    values: list[Any] = []
    widths: list[float] = []
    style: list[Any] = [*_FLUSH]
    for index, (value, label, tone) in enumerate(items):
        strong = TONES[tone][0]
        size = 20 if len(value) <= 4 else 11.5
        number = Paragraph(
            f'<font name="{BOLD}" size="{size}" color="{strong.hexval().replace("0x", "#")}">'
            f"{rich_text(value, BOLD)}</font>",
            STYLES["tile_label"].clone("tile_value", leading=24),
        )
        if index:
            values.append("")
            widths.append(gap)
        column = len(values)
        values.append([number, para(label, "tile_label")])
        widths.append(width)
        style += [
            ("BACKGROUND", (column, 0), (column, 0), PANEL),
            ("LINEABOVE", (column, 0), (column, 0), 2.2, strong),
            ("TOPPADDING", (column, 0), (column, 0), 8),
            ("BOTTOMPADDING", (column, 0), (column, 0), 8),
        ]
    return Table(
        [values], colWidths=widths, hAlign="LEFT", spaceBefore=4, spaceAfter=10,
        style=TableStyle(style),
    )


def labelled(label: str, value: object, style: str = "cell", limit: int = 1_200) -> list[Any]:
    """Small label above its text, for use inside card cells."""
    content = value if isinstance(value, list) else [para(limit_text(value, limit), style)]
    return [para(label.upper(), "label"), *content]


def grid(cells: Sequence[list[Any]], columns: int = 2, tone: str | None = None) -> Table:
    """Equal-width grid of labelled cells that can split between rows."""
    rows: list[list[Any]] = [
        list(cells[index : index + columns]) for index in range(0, len(cells), columns)
    ]
    for row in rows:
        row.extend([""] * (columns - len(row)))
    return Table(
        rows,
        colWidths=[CONTENT_WIDTH / columns] * columns,
        hAlign="LEFT",
        spaceBefore=3,
        spaceAfter=9,
        style=TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), TONES[tone][1] if tone else PANEL),
                ("INNERGRID", (0, 0), (-1, -1), 3, WHITE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ]
        ),
    )


def side_by_side(left: list[Any], right: list[Any], ratio: float = 0.5) -> Table:
    gap = 16.0
    usable = CONTENT_WIDTH - gap
    return Table(
        [[left, "", right]],
        colWidths=[usable * ratio, gap, usable * (1 - ratio)],
        hAlign="LEFT",
        spaceAfter=6,
        style=TableStyle(_FLUSH),
    )


def card(title: Any, badge: Any, cells: Sequence[list[Any]]) -> KeepTogether:
    """Bordered card: title and badge above a two-column grid of cells."""
    half = CONTENT_WIDTH / 2
    rows: list[list[Any]] = [[title, badge]]
    for index in range(0, len(cells), 2):
        pair = list(cells[index : index + 2])
        rows.append(pair + [""] * (2 - len(pair)))
    table = Table(
        rows,
        colWidths=[half, half],
        hAlign="LEFT",
        style=TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.7, LINE),
                ("BACKGROUND", (0, 0), (-1, 0), PANEL),
                ("LINEBELOW", (0, 0), (-1, 0), 0.7, LINE),
                ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                ("VALIGN", (0, 0), (-1, 0), "MIDDLE"),
                ("VALIGN", (0, 1), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        ),
    )
    return KeepTogether([table, Spacer(1, 9)])


# --- Tables --------------------------------------------------------------------
class SplittingTable(LongTable):
    """Table that only breaks inside a row when a fresh page could not hold that row.

    ReportLab otherwise leaves a header without rows at the bottom of a page. A single
    leftover row is also avoided.
    """

    def split(self, availWidth: float, availHeight: float) -> list[Any]:
        self.splitInRow = int(availHeight > 0.8 * _FULL_HEIGHT)
        parts = cast(list[Any], super().split(availWidth, availHeight))
        if len(parts) == 2:
            kept, left = (len(part._cellvalues) - self.repeatRows for part in parts)
            if left == 1 and kept > 2 and kept + left + self.repeatRows == len(self._cellvalues):
                # Move one more row so the next page does not start with a lone row.
                height = sum(self._rowHeights[: kept + self.repeatRows - 1]) + 0.1
                shorter = cast(list[Any], super().split(availWidth, height))
                if len(shorter) == 2:
                    return [shorter[0], CondPageBreak(_FULL_HEIGHT), shorter[1]]
        return parts


def data_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    ratios: Sequence[float],
    styles: Sequence[str] | None = None,
) -> SplittingTable:
    """Page-spanning table with a repeated header. Flowable cells pass through."""
    cell_styles = styles or ["cell"] * len(headers)
    body: list[list[Any]] = [[para(header, "table_header") for header in headers]]
    for row in rows:
        body.append(
            [
                cell
                if isinstance(cell, (Flowable, list))
                else para(cell, cell_styles[index])
                for index, cell in enumerate(row)
            ]
        )
    total = sum(ratios)
    return SplittingTable(
        body,
        colWidths=[CONTENT_WIDTH * ratio / total for ratio in ratios],
        repeatRows=1,
        hAlign="LEFT",
        spaceBefore=4,
        spaceAfter=10,
        style=TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PANEL]),
                ("LINEBELOW", (0, 1), (-1, -1), 0.4, LINE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        ),
    )


def key_values(
    rows: Sequence[tuple[str, Any]], label_ratio: float = 0.3, width: float = CONTENT_WIDTH
) -> Table:
    """Two-column fact list without heavy borders."""
    return Table(
        [
            [
                para(label, "cell_muted"),
                value
                if isinstance(value, (Flowable, list))
                else para(limit_text(value, 1_200), "cell"),
            ]
            for label, value in rows
        ],
        colWidths=[width * label_ratio, width * (1 - label_ratio)],
        hAlign="LEFT",
        spaceBefore=3,
        spaceAfter=10,
        style=TableStyle(
            [
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        ),
    )


def code_lines(lines: Sequence[str]) -> SplittingTable:
    """Code block whose rows can split across pages and whose lines wrap."""
    rows: list[list[Any]] = []
    for line in lines or [""]:
        expanded = line.expandtabs(4)
        stripped = expanded.lstrip(" ")
        indent = min(len(expanded) - len(stripped), 40)
        # Paragraphs collapse runs of spaces, which would break column alignment.
        content = re.sub(
            " {2,}", lambda run: "&#160;" * (len(run.group()) - 1) + " ", rich_text(stripped, MONO)
        )
        rows.append([Paragraph("&#160;" * indent + content or "&#160;", STYLES["code"])])
    return SplittingTable(
        rows,
        colWidths=[CONTENT_WIDTH],
        hAlign="LEFT",
        spaceBefore=3,
        spaceAfter=10,
        style=TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), PANEL),
                ("LINEBEFORE", (0, 0), (0, -1), 2, BLUE_LIGHT),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 0.6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0.6),
                ("TOPPADDING", (0, 0), (-1, 0), 6),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 6),
            ]
        ),
    )


def explainer(term: str, text: str) -> Table:
    """Short 'in plain language' definition box."""
    return Table(
        [[markup(f'<font name="{BOLD}">{rich_text(term, BOLD)}</font> {rich_text(text)}', "cell")]],
        colWidths=[CONTENT_WIDTH],
        hAlign="LEFT",
        spaceBefore=3,
        spaceAfter=9,
        style=TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), BLUE_TINT),
                ("LEFTPADDING", (0, 0), (-1, -1), 11),
                ("RIGHTPADDING", (0, 0), (-1, -1), 11),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        ),
    )
