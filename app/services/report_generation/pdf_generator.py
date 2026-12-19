"""ReportLab document assembly: page templates, cover, contents, and build."""

from io import BytesIO
from typing import Any

from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
)
from reportlab.platypus.tableofcontents import TableOfContents

from app.services.report_generation import knowledge
from app.services.report_generation.components import (
    Fingerprint,
    RiskScale,
    SectionHeading,
    SplittingTable,
    key_values,
    para,
)
from app.services.report_generation.models import CollectedReportData, ReportLimits
from app.services.report_generation.sections import ReportSections
from app.services.vulnerability_intelligence.severity import assessed_risk
from app.services.report_generation.theme import (
    BLUE,
    BLUE_LIGHT,
    BODY,
    BOLD,
    BOTTOM_MARGIN,
    CONTENT_WIDTH,
    LINE,
    MARGIN,
    MUTED,
    NAVY,
    PAGE_HEIGHT,
    PAGE_WIDTH,
    SEVERITY_TONE,
    STYLES,
    TONES,
    TOP_MARGIN,
    WHITE,
    rich_text,
)

_COVER_BAND = 118 * mm


class _ReportDocument(BaseDocTemplate):
    """Two-template document that feeds the contents page, bookmarks, and totals."""

    def __init__(self, output: BytesIO, data: CollectedReportData) -> None:
        super().__init__(
            output,
            pagesize=(PAGE_WIDTH, PAGE_HEIGHT),
            leftMargin=MARGIN,
            rightMargin=MARGIN,
            topMargin=TOP_MARGIN,
            bottomMargin=BOTTOM_MARGIN,
            title="Binary Security Assessment Report",
            author="BinaryLens",
            subject=f"Static security assessment for sample {data.sample_id}",
            lang="en",
        )
        self._data = data
        self._section = ""
        self._pages_laid_out = 0
        self._total_pages = 0

        def frame(name: str, height: float) -> Frame:
            return Frame(
                MARGIN,
                BOTTOM_MARGIN,
                CONTENT_WIDTH,
                height,
                id=name,
                leftPadding=0,
                rightPadding=0,
                topPadding=0,
                bottomPadding=0,
            )

        self.addPageTemplates(
            [
                PageTemplate(
                    id="cover",
                    frames=[frame("cover", PAGE_HEIGHT - _COVER_BAND - BOTTOM_MARGIN - 9 * mm)],
                    onPage=self._draw_cover,
                ),
                PageTemplate(
                    id="content",
                    frames=[frame("content", PAGE_HEIGHT - TOP_MARGIN - BOTTOM_MARGIN)],
                    onPageEnd=self._draw_header_and_footer,
                ),
            ]
        )

    def beforeDocument(self) -> None:
        # multiBuild lays the report out more than once, so the previous pass
        # supplies the page total for "Page x of y".
        self._total_pages = self._pages_laid_out
        self._section = "Contents"
        self._kept_headings: set[int] = set()

    def handle_keepWithNext(self, flowables: list[Any]) -> None:
        """Keep headings with what follows without moving whole tables to a new page.

        ReportLab keeps the heading and the complete next flowable together, which
        leaves large gaps before long tables. Here a heading only needs room for
        itself and the first rows.
        """
        if id(flowables[0]) in self._kept_headings:
            return
        count = 0
        while count < len(flowables) and flowables[count].getKeepWithNext():
            count += 1
        if not count or count == len(flowables):
            return super().handle_keepWithNext(flowables)  # type: ignore[no-any-return]
        headings, following = flowables[:count], flowables[count]
        if isinstance(following, KeepTogether):
            flowables[: count + 1] = [KeepTogether([*headings, *following._content])]
        elif isinstance(following, SplittingTable) and len(following._cellvalues) > 6:
            self._kept_headings.update(map(id, headings))
            height = sum(item.wrap(CONTENT_WIDTH, PAGE_HEIGHT)[1] for item in headings)
            flowables.insert(0, CondPageBreak(height + 42 * mm))
        else:
            super().handle_keepWithNext(flowables)

    def afterPage(self) -> None:
        self._pages_laid_out = self.page

    def afterFlowable(self, flowable: Any) -> None:
        if not isinstance(flowable, SectionHeading):
            return
        self._section = flowable.title
        label = f"{flowable.number}.  {flowable.title}"
        self.canv.bookmarkPage(flowable.key)
        self.canv.addOutlineEntry(label, flowable.key, 0)
        self.notify("TOCEntry", (0, label, self.page, flowable.key))

    def _draw_cover(self, canvas: Any, _document: Any) -> None:
        data = self._data
        canvas.saveState()
        base = PAGE_HEIGHT - _COVER_BAND
        canvas.setFillColor(NAVY)
        canvas.rect(0, base, PAGE_WIDTH, _COVER_BAND, stroke=0, fill=1)
        canvas.setFillColor(BLUE)
        canvas.rect(0, base - 1.4 * mm, PAGE_WIDTH, 1.4 * mm, stroke=0, fill=1)

        # Wordmark with a small lens.
        top = PAGE_HEIGHT - 22 * mm
        canvas.setStrokeColor(BLUE_LIGHT)
        canvas.setLineWidth(2)
        canvas.circle(MARGIN + 7, top + 6, 6, stroke=1, fill=0)
        canvas.line(MARGIN + 11.5, top + 1.5, MARGIN + 16, top - 3)
        canvas.setFillColor(WHITE)
        canvas.setFont(BOLD, 15)
        canvas.drawString(MARGIN + 23, top, "BinaryLens")

        canvas.setFont(BOLD, 30)
        for index, line in enumerate(("Binary Security", "Assessment Report")):
            canvas.drawString(MARGIN, base + 57 * mm - index * 36, line)
        canvas.setFillColor(BLUE_LIGHT)
        canvas.setFont(BODY, 11.5)
        canvas.drawString(
            MARGIN, base + 33 * mm, "Static analysis results, explained for every reader"
        )
        canvas.setFont(BODY, 10)
        canvas.drawString(MARGIN, base + 13 * mm, f"{data.generated_at:%d %B %Y}")

        motif = Fingerprint(data.sha256)
        width, _ = motif.wrap(0, 0)
        left = PAGE_WIDTH - MARGIN - width
        motif.drawOn(canvas, left, base + 33 * mm)
        canvas.setFont(BODY, 7)
        canvas.drawString(left, base + 28 * mm, "Pattern drawn from this")
        canvas.drawString(left, base + 25 * mm, "file's SHA-256 fingerprint")
        self._draw_footer(canvas)
        canvas.restoreState()

    def _draw_header_and_footer(self, canvas: Any, _document: Any) -> None:
        canvas.saveState()
        y = PAGE_HEIGHT - 14 * mm
        canvas.setFillColor(NAVY)
        canvas.setFont(BOLD, 9)
        canvas.drawString(MARGIN, y, "BinaryLens")
        canvas.setFillColor(MUTED)
        canvas.setFont(BODY, 8)
        canvas.drawRightString(PAGE_WIDTH - MARGIN, y, self._section)
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.6)
        canvas.line(MARGIN, y - 6, PAGE_WIDTH - MARGIN, y - 6)
        self._draw_footer(canvas)
        canvas.restoreState()

    def _draw_footer(self, canvas: Any) -> None:
        canvas.setFont(BODY, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(MARGIN, 11 * mm, f"Confidential  |  Report {self._data.report_id}")
        total = f" of {self._total_pages}" if self._total_pages else ""
        canvas.drawRightString(PAGE_WIDTH - MARGIN, 11 * mm, f"Page {self.page}{total}")


class PDFReportGenerator(ReportSections):
    """Render bounded Module 1-5 observations into a paginated PDF."""

    def __init__(self, limits: ReportLimits | None = None) -> None:
        self.limits = limits or ReportLimits.from_environment()

    def generate(self, data: CollectedReportData) -> bytes:
        """Return a complete PDF byte stream without creating a report file."""
        output = BytesIO()
        _ReportDocument(output, data).multiBuild(self._story(data), maxPasses=6)
        content = output.getvalue()
        if not content.startswith(b"%PDF-"):
            raise ValueError("ReportLab did not produce a valid PDF document.")
        if len(content) > self.limits.max_output_bytes:
            raise ValueError("Generated PDF exceeds the configured output limit.")
        return content

    def _story(self, data: CollectedReportData) -> list[Any]:
        contents = TableOfContents(dotsMinLevel=0)
        contents.levelStyles = [STYLES["toc"]]
        story: list[Any] = [
            *self._cover(data),
            NextPageTemplate("content"),
            PageBreak(),
            para("Contents", "section_title"),
            Spacer(1, 4 * mm),
            contents,
            *self._reading_guide(),
        ]
        # A section starts on a new page (None) unless enough of the page is free.
        for build, space in (
            (self._executive_summary, None),
            (self._security_overview, None),
            (self._analyzed_file, 150 * mm),
            (self._static_analysis, None),
            (self._reverse_engineering, 130 * mm),
            (self._protection_assessment, 130 * mm),
            (self._vulnerability_findings, 150 * mm),
            (self._recommendations, 125 * mm),
            (self._technical_appendix, 110 * mm),
            (self._glossary, 110 * mm),
            (self._methodology, 130 * mm),
        ):
            if space is None:
                story.append(PageBreak())
            else:
                story.append(CondPageBreak(space))
            story.extend(build(data))
        return story

    def _cover(self, data: CollectedReportData) -> list[Any]:
        report = data.vulnerability_intelligence
        risk = assessed_risk(report)
        tone = SEVERITY_TONE.get(risk or "", "neutral")
        story: list[Any] = [
            Paragraph(
                rich_text(
                    f"Overall risk: {risk or ('not assessed' if report else 'not available')}",
                    BOLD,
                ),
                STYLES["verdict"].clone("cover_verdict", textColor=TONES[tone][0]),
            ),
            Spacer(1, 2 * mm),
            RiskScale(risk),
        ]
        if report is None or report.status != "completed":
            story.append(
                para(
                    "Based on incomplete results. Section 11 lists what is missing.", "note"
                )
            )
        story += [
            Spacer(1, 2 * mm),
            key_values(
                [
                    ("File name", para(self._filename(data, 110), "cell_bold")),
                    (
                        "File type",
                        f"{data.file_format}: {knowledge.FORMAT_TEXT[data.file_format][0]}",
                    ),
                    ("Architecture", self._architecture(data)),
                    ("File size", f"{data.size_bytes:,} bytes"),
                    ("SHA-256", para(data.sha256, "cell_mono")),
                    ("Analysis date", f"{data.generated_at:%d %B %Y, %H:%M:%S} UTC"),
                    ("Report ID", para(data.report_id, "cell_mono")),
                ],
                0.2,
            ),
            para(
                "BinaryLens examined this file without running it. This report does not "
                "prove that the file is safe, malicious or exploitable.",
                "note",
            ),
        ]
        return story
