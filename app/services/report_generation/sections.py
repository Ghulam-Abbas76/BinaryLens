"""Report content: turns collected Module 2-5 results into readable sections.

Builders only restate values present in ``CollectedReportData``. Missing results are
labelled as missing, and severity, confidence, and risk are copied from Module 5.
"""

import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, cast

from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, KeepTogether, Paragraph, Spacer

from app.reverse_engineering.models import (
    DecompiledFunction,
    FunctionRecord,
    Instruction,
    ReverseEngineeringReport,
)
from app.services.report_generation import knowledge
from app.services.report_generation.components import (
    SEVERITIES,
    ConfidenceBar,
    EntropyChart,
    RiskScale,
    SectionHeading,
    SeverityBars,
    SeverityPill,
    StatusBadge,
    bullets,
    callout,
    card,
    code_lines,
    data_table,
    explainer,
    grid,
    key_values,
    labelled,
    markup,
    para,
    side_by_side,
    tiles,
)
from app.services.report_generation.models import CollectedReportData, ReportLimits
from app.services.report_generation.theme import (
    BOLD,
    CONTENT_WIDTH,
    SEVERITY_TONE,
    STYLES,
    limit_text,
    rich_text,
)
from app.services.vulnerability_intelligence.models import VulnerabilityFinding
from app.services.vulnerability_intelligence.rules import defined_rules
from app.services.vulnerability_intelligence.severity import (
    SEVERITY_ORDER,
    assessed_risk,
)

_BODY_STRINGS = 12
_BODY_INSTRUCTIONS = 14
_BODY_PSEUDOCODE_LINES = 28
_CHART_SECTIONS = 14
_APPENDIX_PSEUDOCODE_FUNCTIONS = 8
_UNAVAILABLE = "Not available"

_MNEMONICS: dict[str, str] = {
    "mov": "Copy a value",
    "movzx": "Copy a small value into a larger space",
    "movsx": "Copy a small signed value into a larger space",
    "lea": "Calculate an address",
    "push": "Save a value on the stack",
    "pop": "Take a value back from the stack",
    "call": "Run another function",
    "ret": "Return to the caller",
    "leave": "Tidy up before returning",
    "jmp": "Continue somewhere else",
    "cmp": "Compare two values",
    "test": "Check a value",
    "add": "Add",
    "sub": "Subtract",
    "xor": "Combine bits (often used to set zero)",
    "and": "Keep selected bits",
    "or": "Combine bits",
    "nop": "Do nothing",
    "inc": "Add one",
    "dec": "Subtract one",
    "endbr64": "Mark a valid jump target",
    "endbr32": "Mark a valid jump target",
    "int3": "Pause for a debugger",
}

_STRING_PRIORITY = [
    "Web address",
    "Windows registry path",
    "Readable message",
    "File or folder path",
    "Library or program name",
]


class ReportSections:
    """Build the story for each report section."""

    limits: ReportLimits = ReportLimits()

    # ------------------------------------------------------------------ contents
    def _reading_guide(self) -> list[Any]:
        return [
            Spacer(1, 6 * mm),
            para("How to read this report", "h2"),
            grid(
                [
                    labelled(
                        "If you want the big picture",
                        "Read sections 1, 2 and 8. They explain the result in everyday "
                        "language and list what to do next. The glossary in section 10 "
                        "explains unfamiliar terms.",
                    ),
                    labelled(
                        "If you need the technical detail",
                        "Read sections 4 to 7 for the evidence behind each result, and "
                        "section 9 for the supporting data. Section 11 states what was "
                        "not covered.",
                    ),
                ]
            ),
            para("Symbols used for check results", "h3"),
            data_table(
                ["Symbol", "Meaning"],
                [
                    [StatusBadge("Good", "good"), "The result is what you would hope to see."],
                    [StatusBadge("Check", "medium"), "Incomplete, or worth a closer look."],
                    [StatusBadge("Missing", "high"), "A protection is switched off."],
                    [
                        StatusBadge("Unknown", "neutral"),
                        "Not determined or not relevant. Unknown never means switched off.",
                    ],
                ],
                [1, 4],
            ),
        ]

    # --------------------------------------------------------- 1 executive summary
    def _executive_summary(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(1, "Executive summary"),
            para(
                f'BinaryLens examined "{self._filename(data, 160)}", {self._file_kind(data)} '
                f"of {_size(data.size_bytes)}. BinaryLens studies a program file without "
                "running it, looks for missing safety features and warning signs, and "
                "explains what it finds.",
                "lead",
            ),
        ]
        report = data.vulnerability_intelligence
        if report is None:
            story += [
                callout(
                    "Overall risk: not available",
                    self._component_message(data, "Vulnerability intelligence")
                    + " Without it, no overall risk can be given. This must not be read "
                    "as a clean result.",
                    "neutral",
                ),
                para("The other sections show everything that was collected successfully."),
            ]
            return story

        counts = report.summary.findings_by_severity
        risk = assessed_risk(report)
        story += [
            callout(
                None,
                [
                    para(f"Overall risk: {risk or 'not assessed'}", "verdict"),
                    Spacer(1, 4),
                    para(self._risk_sentence(data)),
                ],
                SEVERITY_TONE[risk] if risk else "neutral",
            ),
            tiles(
                [
                    (
                        str(counts.get(severity, 0)),
                        severity,
                        SEVERITY_TONE[severity] if counts.get(severity, 0) else "neutral",
                    )
                    for severity in SEVERITIES
                ]
            ),
        ]
        groups = self._groups(data)
        if not groups:
            story.append(
                callout(
                    "No findings were recorded",
                    "None of the BinaryLens checks raised a finding for this file. "
                    "Automated checks cannot see everything, so this is not proof that "
                    "the file is safe.",
                    "good" if report.status == "completed" else "neutral",
                )
            )
        else:
            story += [
                para("What stands out", "h2"),
                para(
                    f"BinaryLens recorded {_count(report.summary.total_findings, 'finding')}. "
                    "The most important points are:"
                ),
            ]
            for group in groups[:5]:
                finding = group[0][1]
                guide = knowledge.RULE_GUIDES.get(finding.rule_id)
                headline = guide.headline if guide else finding.title
                detail = guide.why_care if guide else finding.impact
                story.append(
                    Paragraph(
                        f'<font name="{BOLD}">{rich_text(headline, BOLD)}.</font> '
                        f"{rich_text(detail)} "
                        f"({rich_text(finding.severity)}, {_refs(group)})",
                        STYLES["bullet"],
                        bulletText="\u2022",
                    )
                )
            if len(groups) > 5:
                story.append(
                    para(f"See section 7 for {_count(len(groups) - 5, 'further topic')}.", "note")
                )
            story.append(para("What to do first", "h2"))
            story.extend(
                bullets(
                    [
                        f"{self._text(group[0][1].recommendation)} ({_refs(group)})"
                        for group in groups[:3]
                    ]
                )
            )
        story.append(
            KeepTogether([Spacer(1, 4), callout("In short", self._plain_conclusion(data), "low")])
        )
        return story

    def _risk_sentence(self, data: CollectedReportData) -> str:
        report = data.vulnerability_intelligence
        if report is None or report.status in ("failed", "unsupported"):
            return (
                "The vulnerability assessment did not complete, so this rating only "
                "reflects the absence of results. It must not be read as a clean result."
            )
        hardening = {"missing_security_protection", "security_weakness"}
        top_categories = {
            finding.category
            for finding in report.findings
            if finding.severity == report.overall_risk
        }
        if report.overall_risk in ("Medium", "Low") and not (
            top_categories and top_categories <= hardening
        ):
            return (
                f"The most serious finding was rated {report.overall_risk}. It should be "
                "reviewed, but it is not proof that the file is dangerous."
            )
        return knowledge.RISK_SUMMARY[report.overall_risk]

    def _plain_conclusion(self, data: CollectedReportData) -> str:
        report = data.vulnerability_intelligence
        if report is None or report.status in ("failed", "unsupported"):
            return (
                "The file could not be assessed fully. Repeat the analysis before relying "
                "on it."
            )
        if not report.findings:
            text = "BinaryLens found no issue to act on in the checks that ran."
        elif report.overall_risk in ("Critical", "High"):
            text = (
                "Treat the highest-rated findings as urgent, and have a specialist review "
                "them before the file is trusted."
            )
        elif report.overall_risk == "Informational":
            text = (
                "Nothing here calls for urgent action. The observations are a useful "
                "checklist for a developer or analyst."
            )
        else:
            text = (
                "These results do not show that the file is malicious or that it can be "
                "attacked. The sensible next step is to work through the recommendations "
                "in section 8 the next time the program is built."
            )
        if report.summary.manual_review_count:
            text += (
                f" {_count(report.summary.manual_review_count, 'finding')} should be "
                "confirmed by a person."
            )
        if report.status == "partial" or data.component_errors:
            text += (
                " Some analysis steps did not finish, so the picture is incomplete "
                "(see section 11)."
            )
        return text

    # --------------------------------------------------------- 2 security overview
    def _security_overview(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(2, "Security overview"),
            para("The assessment at a glance.", "lead"),
            para("Overall risk classification", "h2"),
        ]
        report = data.vulnerability_intelligence
        if report is None:
            story.append(
                callout(
                    "Not available",
                    self._component_message(data, "Vulnerability intelligence"),
                    "neutral",
                )
            )
        else:
            status_label, status_tone = _status(report.status)
            categories = [
                (knowledge.CATEGORY_NAMES.get(name, name.replace("_", " ")), str(count))
                for name, count in sorted(
                    report.summary.findings_by_category.items(), key=lambda item: -item[1]
                )
            ]
            story += [
                RiskScale(assessed_risk(report)),
                Spacer(1, 3),
                para(
                    "This is Module 5's own classification: the severity of the most "
                    "serious finding. It is not a score, and findings are not added up.",
                    "note",
                ),
                tiles(
                    [
                        (str(report.summary.total_findings), "Total findings", "low"),
                        (
                            str(report.summary.manual_review_count),
                            "Need a person to review",
                            "low",
                        ),
                        (status_label, "Assessment status", status_tone),
                    ]
                ),
                side_by_side(
                    [
                        para("Findings by severity", "h3"),
                        SeverityBars(report.summary.findings_by_severity),
                    ],
                    [
                        para("Findings by type", "h3"),
                        key_values(
                            categories or [("No findings", "0")],
                            0.8,
                            (CONTENT_WIDTH - 16) * 0.42,
                        ),
                    ],
                    0.58,
                ),
            ]
        story += [
            para("What the severity levels mean", "h2"),
            data_table(
                ["Level", "Meaning", "Typical response"],
                [
                    [SeverityPill(name), meaning, response]
                    for name, meaning, response in knowledge.SEVERITY_MEANING
                ],
                [1.1, 3.6, 1.5],
            ),
            para("Which analysis steps finished", "h2"),
            self._component_table(data),
        ]
        return story

    def _component_table(self, data: CollectedReportData) -> Any:
        rows: list[list[Any]] = []

        def add(name: str, what: str, status: str | None) -> None:
            label, tone = _status(status or "unavailable")
            rows.append([para(name, "cell_bold"), what, StatusBadge(label, tone, 136)])

        static = data.static_analysis
        for key, name, what in (
            ("strings", "Text search", "Readable text inside the file"),
            ("imported_functions", "Imported functions", "Functions borrowed from libraries"),
            ("sections", "File sections", "How the file is divided"),
            ("entropy", "Entropy", "How mixed the data in each section is"),
        ):
            result = _as_mapping(static.results.get(key)) if static is not None else None
            add(name, what, _safe_status(result.get("status")) if result else None)
        reverse = data.reverse_engineering
        protections = data.security_protections
        intelligence = data.vulnerability_intelligence
        for name, what, status in (
            (
                "Disassembly",
                "Machine code turned into instructions",
                reverse.disassembly.status if reverse else None,
            ),
            (
                "Function discovery",
                "Finding the program's functions",
                reverse.function_analysis.status if reverse else None,
            ),
            (
                "Ghidra pseudocode",
                "Approximate source code",
                reverse.decompilation.status if reverse else None,
            ),
            (
                "Protection checks",
                "Built-in safety features",
                protections.status if protections else None,
            ),
            (
                "Vulnerability intelligence",
                "Combining evidence into findings",
                intelligence.status if intelligence else None,
            ),
        ):
            add(name, what, status)
        return data_table(["Step", "What it does", "Result"], rows, [1.7, 2.6, 1.8])

    # -------------------------------------------------------- 3 the analyzed file
    def _analyzed_file(self, data: CollectedReportData) -> list[Any]:
        platform, explanation = knowledge.FORMAT_TEXT[data.file_format]
        reverse = data.reverse_engineering
        bitness = reverse.bitness if reverse else None
        endianness = reverse.endianness if reverse else None
        rows: list[tuple[str, Any]] = [
            ("File name", self._filename(data, 600)),
            ("File format", f"{data.file_format}: {platform}"),
            ("Type of file", _capitalize(self._file_kind(data))),
            ("File size", _size(data.size_bytes, exact=True)),
            ("Processor type", self._architecture(data)),
            ("Bitness", f"{bitness}-bit" if bitness else _UNAVAILABLE),
            ("Byte order", f"{endianness}-endian" if endianness else _UNAVAILABLE),
            ("SHA-256", para(data.sha256, "cell_mono")),
            ("Sample ID", para(data.sample_id, "cell_mono")),
            *self._header_highlights(data),
        ]
        article = "an" if data.file_format == "ELF" else "a"
        return [
            SectionHeading(3, "Understanding the analyzed file"),
            para(
                "Knowing exactly which file was examined matters. The results only apply "
                "to this file, not to other versions with the same name.",
                "lead",
            ),
            explainer(f"What is {article} {data.file_format} file?", explanation),
            key_values(rows),
            para("Why these details matter", "h2"),
            *bullets(
                [
                    "The format and processor type decide which safety features apply. "
                    "Windows and Linux programs use different ones.",
                    "The SHA-256 value is a digital fingerprint. Compare it with the "
                    "fingerprint of your own copy to confirm that this report is about the "
                    "same file.",
                    "Bitness is the size of the numbers and memory addresses a program "
                    "works with. 64-bit programs have far more room for address "
                    "randomization.",
                ]
            ),
        ]

    @staticmethod
    def _header_highlights(data: CollectedReportData) -> list[tuple[str, Any]]:
        pe_header = data.upload_metadata.pe_header
        if data.file_format == "PE" and pe_header is not None:
            return [
                ("Build time in header", _timestamp(pe_header.get("timestamp"))),
                ("Number of sections", pe_header.get("number_of_sections", _UNAVAILABLE)),
            ]
        elf_header = data.upload_metadata.elf_header
        if data.file_format == "ELF" and elf_header is not None:
            return [("System interface (OS ABI)", elf_header.get("os_abi", _UNAVAILABLE))]
        return []

    # ---------------------------------------------------------- 4 static analysis
    def _static_analysis(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(4, "Static analysis results"),
            para(
                "Static analysis means examining a file without running it, like reading "
                "the label and looking inside a package without using what is in it.",
                "lead",
            ),
        ]
        report = data.static_analysis
        if report is None:
            return self._unavailable_section(story, data, "Static analysis")
        story += self._static_strings(data, report.results.get("strings"))
        story += self._static_imports(data, report.results.get("imported_functions"))
        story += self._static_sections(
            data, report.results.get("sections"), report.results.get("entropy")
        )
        return story

    def _static_strings(self, data: CollectedReportData, value: object) -> list[Any]:
        story: list[Any] = [para("Readable text (strings)", "h2")]
        result = _as_mapping(value)
        if result is None or _failed(result):
            return story + self._missing_result("Text search", result)
        strings = [_mapping(item) for item in _as_sequence(result.get("strings"))]
        total = _string_total(result, strings)
        selected: list[tuple[str, str, object]] = []
        seen: set[str] = set()
        for record in strings:
            text = str(record.get("text", ""))
            group = knowledge.string_group(text)
            if group is not None and text not in seen:
                seen.add(text)
                selected.append((group, text, record.get("offset")))
        found = f"{_count(total, 'piece')} of readable text"
        if result.get("results_truncated") is True:
            found += ". The search stopped at its limit, so there may be more"
        story.append(
            self._observation(
                data,
                found + ".",
                "Programs contain text such as messages, file names and web addresses. "
                "Short fragments are often just machine code that happens to look like "
                "letters.",
                "Text can reveal what a program does, which files it uses and whom it "
                "contacts.",
                ("VI-STRING-",),
            )
        )
        if selected:
            story += [
                para("Selected examples", "h3"),
                data_table(
                    ["Kind", "Text found in the file", "Position"],
                    [
                        [
                            group,
                            limit_text(text, min(160, self.limits.max_string_characters)),
                            _hex(offset),
                        ]
                        for group, text, offset in _spread(selected, _BODY_STRINGS)
                    ],
                    [1.5, 3.8, 0.8],
                    ["cell_muted", "cell_mono", "cell_mono"],
                ),
                para(
                    "Examples were chosen because they are readable, not because they are "
                    "suspicious. The text was not verified. More entries are in section 9.",
                    "note",
                ),
            ]
        return story

    def _static_imports(self, data: CollectedReportData, value: object) -> list[Any]:
        story: list[Any] = [para("Imported functions and symbols", "h2")]
        result = _as_mapping(value)
        if result is None or _failed(result):
            return story + self._missing_result("Imported functions", result)
        imports = [_mapping(item) for item in _as_sequence(result.get("imports"))]
        libraries = sorted(
            {str(item["library"]) for item in imports if item.get("library")}
            | {str(item) for item in _as_sequence(result.get("shared_libraries"))}
        )
        found = _count(len(imports), "imported function or symbol", "imported functions and symbols")
        if libraries:
            names = ", ".join(limit_text(name, 60) for name in libraries[:8])
            found += (
                f" and {_count(len(libraries), 'shared library', 'shared libraries')}: {names}"
                + (", and others" if len(libraries) > 8 else "")
            )
        if result.get("results_truncated") is True:
            found += (
                ". The list is incomplete: part of the file is missing"
                if result.get("missing_file_data") is True
                else ". The list was cut short by an analysis limit"
            )
        story.append(
            self._observation(
                data,
                found + ".",
                "An import is a ready-made function borrowed from the operating system or a "
                "library. The list gives a rough idea of what a program is able to do.",
                "Some functions are easy to misuse, and others reveal abilities such as "
                "network access. Normal software uses them too.",
                ("VI-API-", "VI-STRING-COMMAND-COOCCURRENCE"),
            )
        )
        grouped: dict[tuple[str, str], list[str]] = {}
        for item in imports:
            name = item.get("name")
            label = limit_text(name, 60) if name else f"ordinal {item.get('ordinal', 'unknown')}"
            grouped.setdefault(knowledge.import_group(label), []).append(label)
        if grouped:
            ordered = sorted(
                grouped.items(),
                key=lambda item: (item[0] == knowledge.OTHER_IMPORTS, -len(item[1])),
            )
            story += [
                para("What the imported functions are generally used for", "h3"),
                data_table(
                    ["Area", "Typical use", "Count", "Examples"],
                    [
                        [
                            para(group, "cell_bold"),
                            meaning,
                            str(len(names)),
                            ", ".join(names[:5]) + (" ..." if len(names) > 5 else ""),
                        ]
                        for (group, meaning), names in ordered
                    ],
                    [1.3, 1.9, 0.6, 2.9],
                    ["cell", "cell", "cell", "cell_mono"],
                ),
                para(
                    "Areas are assigned from function names to make the list easier to read. "
                    "An import does not prove that a function is ever called.",
                    "note",
                ),
            ]
        return story

    def _static_sections(
        self, data: CollectedReportData, sections_value: object, entropy_value: object
    ) -> list[Any]:
        story: list[Any] = [para("File sections", "h2")]
        result = _as_mapping(sections_value)
        if result is None or _failed(result):
            story += self._missing_result("Section analysis", result)
        else:
            rows = _section_rows(result, None)
            both = [
                limit_text(row["name"], 60)
                for row in rows
                if row["write"] is True and row["execute"] is True
            ]
            found = f"{_count(len(rows), 'section')}."
            if both:
                found += (
                    f" {len(both)} can be both changed and run: {', '.join(both[:6])}"
                    + (", and others." if len(both) > 6 else ".")
                )
            elif rows:
                found += " None is marked as both changeable and runnable."
            story += [
                self._observation(
                    data,
                    found,
                    "A program file is divided into named sections, much like chapters. "
                    "Some hold code, others hold data.",
                    "Sections that can be both changed and run weaken a basic safety "
                    "separation.",
                    ("VI-PROTECT-WX", "VI-PE-WX-SECTION"),
                )
            ]
            largest = sorted(rows, key=lambda row: -(_integer(row["raw"]) or 0))[:6]
            if largest:
                story += [
                    para("Largest sections", "h3"),
                    data_table(
                        ["Section", "Usual purpose", "Size in file", "Can be changed", "Can be run"],
                        [
                            [
                                limit_text(row["name"], 80),
                                knowledge.section_purpose(row["name"]),
                                f"{_bytes(row['raw'])} bytes",
                                _yes_no(row["write"]),
                                _yes_no(row["execute"]),
                            ]
                            for row in largest
                        ],
                        [1.5, 2.1, 1.2, 1.1, 0.9],
                        ["cell_mono", "cell_muted", "cell", "cell", "cell"],
                    ),
                ]
        story += self._static_entropy(data, _as_mapping(entropy_value))
        return story

    def _static_entropy(
        self, data: CollectedReportData, entropy: Mapping[str, object] | None
    ) -> list[Any]:
        story: list[Any] = [para("Entropy", "h2")]
        if entropy is None or _failed(entropy):
            return story + self._missing_result("Entropy analysis", entropy)
        measured: list[tuple[str, float, int]] = []
        for item in map(_mapping, _as_sequence(entropy.get("sections"))):
            score = _number(item.get("entropy_bits_per_byte"))
            size = _integer(item.get("analyzed_bytes")) or 0
            if score is not None and size > 0:
                measured.append((limit_text(item.get("name") or "(unnamed)", 60), score, size))
        story.append(
            explainer(
                "What is entropy?",
                "Entropy measures how mixed the data is, from 0 to 8. A page of the same "
                "letter scores 0. Shuffled, random-looking data scores close to 8. Normal "
                "code often falls around 5 to 6.5. Compressed or encrypted data is usually "
                "above 7. High entropy alone does not prove malware: images, installers "
                "and compressed files score high too.",
            )
        )
        if not measured:
            story.append(para("No section contained data that could be measured.", "note"))
            return story
        threshold = knowledge.HIGH_ENTROPY_THRESHOLD
        # Keep every section above the review line, then fill with the largest ones.
        chosen = sorted(
            range(len(measured)),
            key=lambda index: (measured[index][1] < threshold, -measured[index][2]),
        )[:_CHART_SECTIONS]
        caption = (
            f"Showing {len(chosen)} of the {len(measured)} sections that contain data, "
            "chosen by size."
            if len(chosen) < len(measured)
            else "All sections that contain data are shown."
        )
        highest = max(measured, key=lambda item: item[1])
        above = sum(item[1] >= threshold for item in measured)
        story += [
            KeepTogether(
                [
                    para("Entropy by section", "h3"),
                    EntropyChart(
                        [(measured[index][0], measured[index][1]) for index in sorted(chosen)],
                        threshold,
                    ),
                    para(
                        f"{caption} The dashed line at {threshold:g} is where Module 5 "
                        "suggests a closer look, provided the section holds at least 256 "
                        "bytes.",
                        "note",
                    ),
                ]
            ),
            self._observation(
                data,
                f"The highest value is {highest[1]:.2f}, in section {highest[0]}. "
                + (
                    f"{_count(above, 'section')} reached the review line."
                    if above
                    else "No section reached the review line."
                ),
                "Sections at or above the line contain densely packed data."
                if above
                else "No section looks compressed or encrypted as a whole.",
                "Dense data is harder to inspect, so analysts like to know where it is.",
                ("VI-ENTROPY-",),
            ),
        ]
        return story

    def _observation(
        self,
        data: CollectedReportData,
        found: str,
        meaning: str,
        relevance: str,
        rule_prefixes: tuple[str, ...],
    ) -> Any:
        """Answer the four reader questions; the concern comes from Module 5 only."""
        report = data.vulnerability_intelligence
        matches = [
            item for item in self._numbered(data) if item[1].rule_id.startswith(rule_prefixes)
        ]
        if report is None or report.status in ("failed", "unsupported"):
            concern = "Could not be judged, because the vulnerability assessment is not available."
        elif matches:
            concern = (
                f"Worth a review. BinaryLens raised {_count(len(matches), 'finding')} "
                f"({_refs(matches)}), rated up to {matches[0][1].severity}. See section 7."
            )
        else:
            concern = "BinaryLens raised no finding about this."
        return grid(
            [
                labelled("What was discovered?", found),
                labelled("What does it mean?", meaning),
                labelled("Why is it relevant?", relevance),
                labelled(
                    "Is it a security concern?", concern, "cell_bold" if matches else "cell"
                ),
            ]
        )

    # ------------------------------------------------------ 5 reverse engineering
    def _reverse_engineering(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(5, "Reverse engineering analysis"),
            para(
                "Reverse engineering means working out how a finished program is built, "
                "without having its original source code.",
                "lead",
            ),
        ]
        report = data.reverse_engineering
        if report is None:
            return self._unavailable_section(story, data, "Reverse engineering")
        disassembly = report.disassembly
        analysis = report.function_analysis
        own = [item for item in analysis.functions if _is_in_file(item)]
        imported = len(analysis.functions) - len(own)
        pseudocode = _pseudocode(report)
        story += [
            tiles(
                [
                    (f"{report.bitness}-bit" if report.bitness else "Unknown", "Bitness", "low"),
                    (f"{disassembly.instruction_count:,}", "Instructions decoded", "low"),
                    (f"{len(own):,}", "Functions in the file", "low"),
                    (f"{len(pseudocode):,}", "Functions with pseudocode", "low"),
                ]
            ),
            key_values(
                [
                    ("Processor type", self._architecture(data)),
                    (
                        "Disassembly",
                        _status_line(
                            disassembly.status,
                            f"{disassembly.processed_bytes:,} bytes of code examined.",
                        ),
                    ),
                    (
                        "Function discovery",
                        _status_line(
                            analysis.status,
                            f"{len(own):,} in the file and {imported:,} imported."
                            + (
                                " The list was cut short by an analysis limit."
                                if analysis.results_truncated
                                else ""
                            ),
                        ),
                    ),
                    (
                        "Ghidra",
                        _status_line(
                            report.ghidra.status,
                            "Ghidra is installed and was started."
                            if report.ghidra.available
                            else "Ghidra was not available for this analysis.",
                        ),
                    ),
                    (
                        "Pseudocode",
                        _status_line(
                            report.decompilation.status,
                            f"{_count(len(pseudocode), 'function')} reconstructed."
                            + (
                                " Output was cut short by an analysis limit."
                                if report.decompilation.output_truncated
                                else ""
                            ),
                        ),
                    ),
                ]
            ),
        ]
        messages = list(
            dict.fromkeys(item.message for item in [*report.errors, *report.warnings])
        )
        if messages:
            story.append(para("Notes from the analysis", "h3"))
            story.extend(bullets([self._text(item) for item in messages[:12]]))

        example = self._example_function(data, pseudocode)
        story += [
            para("Disassembly", "h2"),
            explainer(
                "What is disassembly?",
                "A program is stored as numbers that a processor understands. Disassembly "
                "translates those numbers into short instructions that a specialist can "
                "read.",
            ),
        ]
        excerpt, title = _excerpt(disassembly.instructions, example)
        if excerpt:
            story += [
                para(title, "h3"),
                data_table(
                    ["Address", "Instruction", "In plain words"],
                    [
                        [
                            f"{item.address:#x}",
                            limit_text(f"{item.mnemonic} {item.operands}".strip(), 200),
                            _explain(item.mnemonic),
                        ]
                        for item in excerpt
                    ],
                    [1.3, 3, 2.3],
                    ["cell_mono", "cell_mono", "cell_muted"],
                ),
                para(
                    f"Displaying {len(excerpt)} of {disassembly.instruction_count:,} decoded "
                    "instructions as an example. A longer excerpt is in section 9.",
                    "note",
                ),
            ]
        else:
            story.append(para("No instructions were decoded for this file."))

        story += [
            para("Pseudocode", "h2"),
            explainer(
                "What is pseudocode?",
                "Pseudocode is an approximate reconstruction of the program's source code. "
                "It is easier to read than instructions, so analysts use it to understand "
                "what a function does. Names and details may differ from the original.",
            ),
        ]
        if example is None:
            reason = self._text(report.ghidra.error.message) + " " if report.ghidra.error else ""
            story.append(
                callout(
                    "No pseudocode is available for this file",
                    reason + "BinaryLens relies on Ghidra for pseudocode, and none was "
                    "returned for this file. Nothing has been invented to fill the gap.",
                    "neutral",
                )
            )
            return story
        lines = (example.pseudocode or "").strip("\r\n").splitlines()
        shown = lines[:_BODY_PSEUDOCODE_LINES]
        address = f" at {example.start_address:#x}" if example.start_address is not None else ""
        story += [
            para(f"Example: {limit_text(example.name, 120)}{address}", "h3"),
            code_lines([line[:400] for line in shown]),
        ]
        if len(lines) > len(shown):
            story.append(para(f"Displaying {len(shown)} of {len(lines)} lines.", "note"))
        return story

    def _example_function(
        self, data: CollectedReportData, functions: list[DecompiledFunction]
    ) -> DecompiledFunction | None:
        """Prefer a named function from a finding, then main, then a short one."""
        affected = {
            evidence.function_name
            for _, finding in self._numbered(data)
            for evidence in finding.evidence
            if evidence.function_name and not evidence.function_name.startswith("FUN_")
        }

        def rank(function: DecompiledFunction) -> tuple[bool, bool, bool, int]:
            length = (function.pseudocode or "").strip().count("\n")
            return (
                function.name not in affected,
                function.name.strip("_") != "main",
                not 5 <= length <= _BODY_PSEUDOCODE_LINES,
                length,
            )

        return min(functions, key=rank, default=None)

    # ------------------------------------------------------------- 6 protections
    def _protection_assessment(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(6, "Security protection assessment"),
            para(
                "Modern systems offer safety features that a program can switch on when it is "
                "built. They work like seat belts: they do not prevent mistakes, but they "
                "limit the harm.",
                "lead",
            ),
        ]
        report = data.security_protections
        if report is None:
            return self._unavailable_section(story, data, "Security protection")
        if not report.protections:
            story.append(
                callout(
                    "No protection results",
                    "Module 4 returned no protection checks for this file.",
                    "neutral",
                )
            )
        else:
            story += [
                data_table(
                    ["Protection", "Result"],
                    [
                        [
                            _guide(item.name).name,
                            StatusBadge(
                                *knowledge.protection_status(item.name, item.status), 128
                            ),
                        ]
                        for item in report.protections
                    ],
                    [3.2, 1.6],
                ),
                para(
                    "Unknown does not mean disabled. These results come from settings stored "
                    "in the file. They do not prove what the operating system will enforce "
                    "when the program runs, and a missing protection does not prove that the "
                    "program can be attacked.",
                    "note",
                ),
                para("Each check explained", "h2"),
            ]
        for item in report.protections:
            guide = _guide(item.name)
            label, tone = knowledge.protection_status(item.name, item.status)
            evidence = [
                para(limit_text(line, 300), "cell_mono") for line in item.evidence[:6]
            ] or [para("No evidence was returned.", "cell_muted")]
            if len(item.evidence) > 6:
                evidence.append(para(f"{len(item.evidence) - 6} more not shown.", "cell_muted"))
            judged = item.explanation
            if item.error_code:
                judged += f" (Reason code: {item.error_code})"
            story.append(
                card(
                    para(guide.name, "cell_bold"),
                    StatusBadge(label, tone),
                    [
                        labelled("What it does", guide.what),
                        labelled("Evidence in the file", evidence),
                        labelled("Why it matters", guide.matters),
                        labelled(
                            f"How it was judged (Module 4: {item.status.replace('_', ' ')})",
                            judged,
                        ),
                        labelled("If it is missing", guide.absence),
                        labelled(
                            "Limits of this check", " ".join(item.limitations) or "None stated."
                        ),
                    ],
                )
            )
        if report.errors:
            story.append(para("Checks that could not be completed", "h3"))
            story.extend(bullets([self._text(item.message) for item in report.errors]))
        return story

    # ---------------------------------------------------------------- 7 findings
    def _vulnerability_findings(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(7, "Vulnerability intelligence findings"),
            para(
                "A finding is an observation that deserves attention. Each one states what "
                "was seen, why it matters, what to do, and what remains uncertain.",
                "lead",
            ),
        ]
        report = data.vulnerability_intelligence
        if report is None:
            return self._unavailable_section(story, data, "Vulnerability intelligence")
        groups = self._groups(data)
        if not groups:
            incomplete = report.status != "completed"
            story.append(
                callout(
                    "Module 5 returned no findings for this file",
                    "None of its rules matched."
                    + (
                        " Some analysis steps did not finish, so some checks may not have had "
                        "any data to work with."
                        if incomplete
                        else ""
                    )
                    + " This does not prove that the file is free of problems.",
                    "neutral" if incomplete else "good",
                )
            )
        else:
            story += [
                data_table(
                    ["Ref", "Finding", "Severity", "Confidence", "Nature"],
                    [
                        [
                            reference,
                            _finding_title(finding),
                            SeverityPill(finding.severity),
                            ConfidenceBar(finding.confidence),
                            knowledge.finding_nature(finding)[0],
                        ]
                        for group in groups
                        for reference, finding in group
                    ],
                    [0.62, 2.75, 1.2, 1.2, 1.6],
                ),
                para(
                    "Severity is how serious the issue could be. Confidence is how sure "
                    "BinaryLens is that the observation is accurate. It is not the chance of "
                    "an attack. Both values come unchanged from Module 5.",
                    "note",
                ),
            ]
        omitted = len(report.findings) - sum(map(len, groups))
        if omitted > 0:
            story.append(
                para(
                    f"The display limit left out {_count(omitted, 'finding')}. The totals in "
                    "this report still include them.",
                    "note",
                )
            )
        for group in groups:
            story += self._finding_group(group)
        if report.errors:
            story.append(para("Issues during the assessment", "h3"))
            story.extend(bullets([self._text(item.message) for item in report.errors]))
        return story

    def _finding_group(self, group: list[tuple[str, VulnerabilityFinding]]) -> list[Any]:
        """Explain a rule once, then list each finding's own identity and evidence."""
        finding = group[0][1]
        guide = knowledge.RULE_GUIDES.get(finding.rule_id)
        nature, nature_text = knowledge.finding_nature(finding)
        confidences = sorted({item.confidence for _, item in group})
        cwe = (
            f"{finding.cwe_id}: {finding.cwe_name or 'description not available'}."
            f" {knowledge.CWE_PLAIN.get(finding.cwe_id, '')}".strip()
            if finding.cwe_id
            else "Not assigned. The evidence is not specific enough for a weakness category."
        )
        sources = sorted(
            {
                source
                for _, item in group
                for source in (item.source_modules or [item.source_module])
            }
        )
        rule = next((item for item in defined_rules() if item.rule_id == finding.rule_id), None)
        facts: list[tuple[str, Any]] = []
        if len(group) == 1:
            facts.append(("Finding ID", para(finding.finding_id, "cell_mono")))
        facts += [
            ("Weakness category (CWE)", cwe),
            ("Source", ", ".join(knowledge.MODULE_NAMES.get(item, item) for item in sources)),
            (
                "Technical description",
                self._text(f"{finding.description} {finding.impact}"),
            ),
            (
                "Why it was flagged",
                (
                    " ".join(rule.required_evidence)
                    if rule
                    else "Module 5 does not describe the detection logic."
                )
                + f" (Rule {finding.rule_id})",
            ),
            ("Why this severity", self._text(finding.severity_reason)),
        ]
        story: list[Any] = [
            CondPageBreak(80 * mm),
            para(f"{_refs(group)}: {limit_text(finding.title, 300)}", "h2"),
            grid(
                [
                    [para("SEVERITY", "label"), SeverityPill(finding.severity)],
                    [
                        para("CONFIDENCE", "label"),
                        ConfidenceBar(confidences[0])
                        if len(confidences) == 1
                        else para(f"{confidences[0]}% to {confidences[-1]}%", "cell_bold"),
                    ],
                    labelled("Nature", nature, "cell_bold"),
                ],
                3,
            ),
            para("In plain language", "h3"),
            grid(
                [
                    labelled(
                        "What was detected?", f"{guide.headline if guide else finding.title}."
                    ),
                    labelled("What does it mean?", guide.meaning if guide else finding.description),
                    labelled(
                        "Why should someone care?", guide.why_care if guide else finding.impact
                    ),
                    labelled(
                        "What could the impact be?",
                        guide.consequence if guide else finding.impact,
                    ),
                ],
                tone="low",
            ),
            para("Technical evidence", "h3"),
            key_values(facts, 0.25),
        ]
        if len(group) > 1:
            story.append(
                data_table(
                    ["Ref", guide.entity_label if guide else "Item", "Confidence", "Finding ID"],
                    [
                        [
                            reference,
                            _entity(item) or item.title,
                            f"{item.confidence}%",
                            item.finding_id,
                        ]
                        for reference, item in group
                    ],
                    [0.7, 2, 1, 3],
                    ["cell_bold", "cell_mono", "cell", "cell_mono"],
                )
            )
        story += self._evidence(group, _evidence_shown(group), "in section 9")
        hint = f" Build settings: {guide.build_hint}" if guide and guide.build_hint else ""
        story += [
            para("What to do", "h3"),
            grid(
                [
                    labelled("Recommended action", finding.recommendation + hint),
                    labelled("How to check the result", _verification(guide)),
                ],
                tone="good",
            ),
            para("What is known and what is not", "h3"),
            key_values(
                [
                    ("What BinaryLens knows", nature_text),
                    (
                        "What cannot be confirmed",
                        " ".join(finding.limitations)
                        or "Static analysis cannot show how the program behaves when it runs.",
                    ),
                    (
                        "Manual review",
                        "Needed. A person should confirm the finding and its relevance."
                        if finding.requires_manual_review
                        else "Not specifically requested by Module 5.",
                    ),
                ],
                0.25,
            ),
        ]
        return story

    def _evidence(
        self,
        group: Sequence[tuple[str, VulnerabilityFinding]],
        per_finding: int,
        elsewhere: str,
    ) -> list[Any]:
        rows: list[list[Any]] = []
        hidden = 0
        for reference, finding in group:
            for evidence in finding.evidence[:per_finding]:
                location = evidence.function_name or evidence.section_name or ""
                if evidence.address is not None:
                    location = f"{limit_text(location, 80)} {evidence.address:#x}".strip()
                rows.append(
                    [
                        reference,
                        knowledge.MODULE_NAMES.get(
                            evidence.source_module, evidence.source_module
                        ).replace("(Module ", "(Module\u00a0"),
                        limit_text(evidence.detail, 600),
                        limit_text(location, 120) if location else "Whole file",
                    ]
                )
            hidden += max(0, len(finding.evidence) - per_finding)
        if not rows:
            return [para("Module 5 returned no evidence entries.", "note")]
        story: list[Any] = [
            data_table(
                ["Ref", "Source", "Evidence", "Location"],
                rows,
                [0.62, 1.4, 3.5, 1.35],
                ["cell_bold", "cell_muted", "cell", "cell_mono"],
            )
        ]
        if hidden:
            entries = _count(hidden, "more evidence entry", "more evidence entries")
            story.append(para(f"{entries} {elsewhere}.", "note"))
        return story

    # --------------------------------------------------------- 8 recommendations
    def _recommendations(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(8, "Prioritized recommendations"),
            para(
                "Every recommendation below comes from a finding in this file. The order "
                "follows the severity given by Module 5.",
                "lead",
            ),
        ]
        if data.vulnerability_intelligence is None:
            story.append(
                callout(
                    "Recommendations are not available",
                    "Module 5 did not return a result, so there is nothing to base "
                    "recommendations on.",
                    "neutral",
                )
            )
            return story
        groups = [group for group in self._groups(data) if group[0][1].recommendation.strip()]
        if not groups:
            story.append(
                para("No finding-specific recommendations were returned by Module 5.")
            )
            return story
        for title, severities, description in knowledge.PRIORITY_GROUPS:
            selected = [group for group in groups if group[0][1].severity in severities]
            if not selected:
                continue
            cards: list[Any] = []
            for group in selected:
                finding = group[0][1]
                guide = knowledge.RULE_GUIDES.get(finding.rule_id)
                hint = f" {guide.build_hint}" if guide and guide.build_hint else ""
                cards.append(
                    card(
                        para(f"{limit_text(finding.title, 200)} ({_refs(group)})", "cell_bold"),
                        SeverityPill(finding.severity),
                        [
                            labelled(
                                "Issue", f"{guide.headline}." if guide else finding.description
                            ),
                            labelled("Recommended action", finding.recommendation + hint),
                            labelled("Why it matters", guide.why_care if guide else finding.impact),
                            labelled("How to check the improvement", _verification(guide)),
                        ],
                    )
                )
            # Keep the group title with its first card. The card is unpacked because
            # ReportLab cannot measure one KeepTogether inside another.
            opening = [para(title, "h2"), para(description, "note"), *cards[0]._content]
            story += [KeepTogether(opening), *cards[1:]]
        return story

    # ---------------------------------------------------------------- 9 appendix
    def _technical_appendix(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(9, "Technical evidence appendix"),
            para(
                "Supporting data for specialists. Long lists are shortened, and the number of "
                "entries shown is always stated.",
                "lead",
            ),
            *self._appendix_header(data),
        ]
        static = data.static_analysis
        results: Mapping[str, object] = static.results if static is not None else {}
        story += self._appendix_sections(results.get("sections"), results.get("entropy"))
        story += self._appendix_imports(results.get("imported_functions"))
        story += self._appendix_strings(results.get("strings"))
        if data.security_protections is not None and data.security_protections.protections:
            story += [
                para("Protection evidence", "h2"),
                data_table(
                    ["Module 4 check", "Status", "Evidence"],
                    [
                        [
                            item.name,
                            item.status,
                            limit_text("\n".join(item.evidence) or "None returned", 1_000),
                        ]
                        for item in data.security_protections.protections
                    ],
                    [1.4, 1.1, 4],
                    ["cell_mono", "cell_mono", "cell_mono"],
                ),
            ]
        if data.reverse_engineering is not None:
            story += self._appendix_reverse(data.reverse_engineering)
        # Only findings whose evidence was shortened in section 7 need repeating.
        groups = [
            group
            for group in self._groups(data)
            if any(len(item.evidence) > _evidence_shown(group) for _, item in group)
        ]
        if groups:
            story.append(para("Further finding evidence", "h2"))
            for group in groups:
                story.append(para(f"{_refs(group)}: rule {group[0][1].rule_id}", "h3"))
                story += self._evidence(
                    group,
                    self.limits.max_evidence_per_finding,
                    "not shown because of the display limit",
                )
        return story

    @staticmethod
    def _appendix_header(data: CollectedReportData) -> list[Any]:
        metadata = data.upload_metadata
        story: list[Any] = [para(f"{data.file_format} header metadata", "h2")]
        rows: list[tuple[str, object]] = []
        if data.file_format == "PE" and metadata.pe_header is not None:
            header = metadata.pe_header
            machine = _mapping(header.get("machine_type"))
            rows = [
                ("Header signature", header.get("signature")),
                ("PE header offset", _hex(header.get("offset"))),
                ("Machine type", f"{machine.get('name', 'unknown')} ({_hex(machine.get('code'))})"),
                ("Optional header", header.get("optional_header_magic")),
                ("Optional header size", f"{_bytes(header.get('size_of_optional_header'))} bytes"),
                ("Characteristics", _hex(header.get("characteristics"))),
                ("Section count", header.get("number_of_sections")),
                ("Build time in header", _timestamp(header.get("timestamp"))),
                ("COFF symbols", header.get("number_of_symbols")),
            ]
        elif data.file_format == "ELF" and metadata.elf_header is not None:
            header = metadata.elf_header
            rows = [
                ("ELF class", header.get("architecture_class")),
                ("Byte order", header.get("endianness")),
                ("ELF version", header.get("elf_version")),
                (
                    "OS ABI",
                    f"{header.get('os_abi', 'unknown')} "
                    f"(code {header.get('os_abi_code', 'unknown')})",
                ),
            ]
        if not rows:
            return [*story, para("Header metadata was not stored for this sample.", "note")]
        return [
            *story,
            key_values(
                [(label, _UNAVAILABLE if value is None else value) for label, value in rows]
            ),
        ]

    def _appendix_sections(self, value: object, entropy_value: object) -> list[Any]:
        story: list[Any] = [para("Sections", "h2")]
        result = _as_mapping(value)
        if result is None or _failed(result):
            return story + self._missing_result("Section analysis", result)
        rows = _section_rows(result, _as_mapping(entropy_value))
        if not rows:
            return [*story, para("No sections were returned.", "note")]
        shown = rows[: self.limits.max_sections]
        return [
            *story,
            data_table(
                ["Section", "Address", "Size in memory", "Size in file", "Entropy", "Access"],
                [
                    [
                        limit_text(row["name"], 120),
                        _hex(row["address"]),
                        _bytes(row["virtual"]),
                        _bytes(row["raw"]),
                        "n/a" if row["entropy"] is None else f"{row['entropy']:.3f}",
                        _access(row),
                    ]
                    for row in shown
                ],
                [1.9, 1.2, 1.2, 1.1, 0.9, 0.8],
                ["cell_mono", "cell_mono", "cell", "cell", "cell", "cell_mono"],
            ),
            para(
                _shown("section", len(shown), len(rows), result)
                + " Sizes are in bytes. Access: R = read, W = write, X = run, ? = not stated.",
                "note",
            ),
        ]

    def _appendix_imports(self, value: object) -> list[Any]:
        story: list[Any] = [para("Imported functions and symbols", "h2")]
        result = _as_mapping(value)
        if result is None or _failed(result):
            return story + self._missing_result("Imported functions", result)
        imports = [_mapping(item) for item in _as_sequence(result.get("imports"))]
        if not imports:
            return [*story, para("No imported functions were returned.", "note")]
        shown = imports[: self.limits.max_imports]
        columns: list[tuple[str, float, str, list[str | None]]] = [
            (
                "Function or symbol",
                2.8,
                "cell_mono",
                [limit_text(item.get("name") or "(by ordinal)", 300) for item in shown],
            ),
            (
                "Library",
                1.9,
                "cell_mono",
                [
                    limit_text(item["library"], 200) if item.get("library") else None
                    for item in shown
                ],
            ),
            (
                "Ordinal",
                0.8,
                "cell",
                [
                    None if item.get("ordinal") is None else str(item["ordinal"])
                    for item in shown
                ],
            ),
            (
                "Import address",
                1.2,
                "cell_mono",
                [
                    _hex(address) if address is not None else None
                    for address in (
                        _mapping(item.get("metadata")).get("import_address") for item in shown
                    )
                ],
            ),
        ]
        # A column that the file format never fills in only adds noise.
        columns = [column for column in columns if any(column[3])]
        story += [
            para(f"{name}: not stated in this file.", "note")
            for name in ("Library",)
            if all(column[0] != name for column in columns)
        ]
        return [
            *story,
            data_table(
                [column[0] for column in columns],
                [
                    ["Not stated" if cell is None else cell for cell in row]
                    for row in zip(*(column[3] for column in columns), strict=True)
                ],
                [column[1] for column in columns],
                [column[2] for column in columns],
            ),
            para(_shown("imported function", len(shown), len(imports), result), "note"),
        ]

    def _appendix_strings(self, value: object) -> list[Any]:
        story: list[Any] = [para("Extracted strings", "h2")]
        result = _as_mapping(value)
        if result is None or _failed(result):
            return story + self._missing_result("Text search", result)
        strings = [_mapping(item) for item in _as_sequence(result.get("strings"))]
        if not strings:
            return [*story, para("No strings were returned.", "note")]
        # Recognisable text first, original order otherwise.
        ordered = sorted(
            strings, key=lambda item: knowledge.string_group(str(item.get("text", ""))) is None
        )
        shown = ordered[: self.limits.max_strings]
        return [
            *story,
            data_table(
                ["Text", "Offset", "Encoding"],
                [
                    [
                        limit_text(item.get("text", ""), self.limits.max_string_characters),
                        _hex(item.get("offset")),
                        limit_text(item.get("encoding", "Unknown"), 40),
                    ]
                    for item in shown
                ],
                [4.6, 1, 1],
                ["cell_mono", "cell_mono", "cell_muted"],
            ),
            para(
                _shown("string", len(shown), _string_total(result, strings), result)
                + " Recognisable text is listed first. Content is untrusted and unverified.",
                "note",
            ),
        ]

    def _appendix_reverse(self, report: ReverseEngineeringReport) -> list[Any]:
        story: list[Any] = [para("Functions in the file", "h2")]
        own = [item for item in report.function_analysis.functions if _is_in_file(item)]
        if own:
            shown = own[: self.limits.max_functions]
            story += [
                data_table(
                    ["Function", "Start", "Size", "Evidence", "Source"],
                    [
                        [
                            limit_text(item.name, 200),
                            _hex(item.start_address),
                            _bytes(item.size_bytes),
                            _function_evidence(item),
                            limit_text(item.source, 60).replace("_", " "),
                        ]
                        for item in shown
                    ],
                    [2.5, 1.2, 0.8, 1.2, 1.3],
                    ["cell_mono", "cell_mono", "cell", "cell_muted", "cell_muted"],
                ),
                para(_shown("function", len(shown), len(own)), "note"),
            ]
        else:
            story.append(
                para("No functions inside the file were identified by name or by Ghidra.", "note")
            )
        regions = report.function_analysis.heuristic_code_regions
        if regions:
            listed = ", ".join(
                f"{limit_text(item.name, 60)} {item.start_address:#x} to {item.end_address:#x}"
                for item in regions[:12]
            )
            story.append(
                para(
                    f"Areas marked as runnable code (not confirmed functions): {listed}"
                    + (", and others." if len(regions) > 12 else "."),
                    "note",
                )
            )

        disassembly = report.disassembly
        code = disassembly.instructions[: self.limits.max_disassembly_instructions]
        story.append(para("Disassembly excerpt", "h2"))
        if code:
            width = max(len(f"{item.address:x}") for item in code)
            omitted = max(0, disassembly.instruction_count - len(code))
            story += [
                code_lines(
                    [
                        f"{item.address:0{width}x}  {item.bytes[:24]:<24}  "
                        f"{item.mnemonic:<8}{limit_text(item.operands, 200)}"
                        for item in code
                    ]
                ),
                para(
                    f"Displaying {len(code):,} of {disassembly.instruction_count:,} "
                    f"instructions from the start of the code; {omitted:,} omitted. "
                    f"Status: {_status(disassembly.status)[0].lower()}.",
                    "note",
                ),
            ]
        else:
            story.append(para("No instructions were decoded for this file.", "note"))

        ghidra = report.ghidra
        story += [
            para("Ghidra status", "h2"),
            key_values(
                [
                    ("Available", "Yes" if ghidra.available else "No"),
                    ("Execution", _status(ghidra.status)[0]),
                    (
                        "Exit code",
                        "Not reported" if ghidra.return_code is None else ghidra.return_code,
                    ),
                    ("Functions returned", len(ghidra.functions)),
                    ("Output cut short", "Yes" if ghidra.output_truncated else "No"),
                    ("Message", self._text(ghidra.error.message) if ghidra.error else "None"),
                ]
            ),
        ]
        functions = _pseudocode(report)
        if not functions:
            return story
        story.append(para("Pseudocode excerpts", "h2"))
        remaining = self.limits.max_pseudocode_characters
        used = 0
        # Named functions that Ghidra rebuilt without warnings are the most useful.
        for function in sorted(
            functions,
            key=lambda item: (
                item.name.startswith(("FUN_", "_", ".")),
                "WARNING:" in (item.pseudocode or ""),
            ),
        )[:_APPENDIX_PSEUDOCODE_FUNCTIONS]:
            if remaining <= 0:
                break
            source = (function.pseudocode or "").strip("\r\n")
            text = source[:remaining]
            if len(text) < len(source) and "\n" in text:
                text = text[: text.rindex("\n")]
            remaining -= len(text) if len(text) == len(source) else remaining
            used += 1
            story += [
                para(f"{limit_text(function.name, 120)} ({_hex(function.start_address)})", "h3"),
                code_lines(text.splitlines()),
            ]
            if len(text) < len(source):
                story.append(para("This function was cut short by the display limit.", "note"))
        story.append(
            para(
                f"Displaying {used} of {_count(len(functions), 'function')} with pseudocode.",
                "note",
            )
        )
        return story

    # --------------------------------------------------------------- 10 glossary
    @staticmethod
    def _glossary(data: CollectedReportData) -> list[Any]:
        return [
            SectionHeading(10, "Cybersecurity glossary"),
            para("Terms used in this report, explained simply.", "lead"),
            data_table(
                ["Term", "Meaning"],
                [
                    [para(item.term, "cell_bold"), item.meaning]
                    for item in knowledge.GLOSSARY
                    if data.file_format in item.formats
                ],
                [1.4, 4.6],
            ),
        ]

    # ------------------------------------------------------------ 11 methodology
    def _methodology(self, data: CollectedReportData) -> list[Any]:
        story: list[Any] = [
            SectionHeading(11, "Methodology and limitations"),
            para("How the results were produced, and how far they can be trusted.", "lead"),
            callout(
                "The file was never run",
                "BinaryLens reads uploaded files as data. The analysis is entirely static, so "
                "nothing in this report describes how the program behaves while running.",
                "low",
            ),
            para("How BinaryLens works", "h2"),
            data_table(
                ["Module", "Contribution to this report"],
                knowledge.METHOD_STEPS,
                [1.7, 4.3],
                ["cell_bold", "cell"],
            ),
            para("What automated analysis can and cannot establish", "h2"),
            grid(
                [
                    labelled(
                        "It can show",
                        "Which settings, functions and text the file contains, which "
                        "protections it declares, and which patterns deserve a closer look.",
                    ),
                    labelled(
                        "It cannot show",
                        "Whether a weakness can really be exploited, whether the file is "
                        "malicious or safe, or how the program behaves when it runs.",
                    ),
                ]
            ),
            para(
                "A person should review the findings because automated rules do not understand "
                "what a program is for. The same function can be harmless in one program and "
                "risky in another."
            ),
            para("Incomplete or failed steps", "h2"),
        ]
        gaps = self._gaps(data)
        story.extend(bullets(gaps) if gaps else [para("All analysis steps completed.")])
        report = data.vulnerability_intelligence
        if report is not None:
            partial = [
                knowledge.MODULE_NAMES.get(name, name)
                for name, item in report.components.items()
                if item.status == "partial"
            ]
            if partial and report.findings:
                story.append(
                    para(
                        "Module 5 lowers its confidence when a source is only partly "
                        f"complete. That applied here: {', '.join(partial)}.",
                        "note",
                    )
                )
            if report.limitations:
                story.append(para("Limits stated by Module 5", "h2"))
                story.extend(bullets([self._text(item) for item in report.limitations]))
        return story

    def _gaps(self, data: CollectedReportData) -> list[str]:
        """List everything that was missing, partial, or undetermined."""
        gaps = [self._text(message) for message in data.component_errors.values()]
        gaps += [
            self._component_message(data, name)
            for name, result in (
                ("Static analysis", data.static_analysis),
                ("Reverse engineering", data.reverse_engineering),
                ("Security protection", data.security_protections),
                ("Vulnerability intelligence", data.vulnerability_intelligence),
            )
            if result is None
        ]
        if data.static_analysis is not None:
            for key, name in (
                ("strings", "Text search"),
                ("imported_functions", "Imported functions"),
                ("sections", "Section analysis"),
                ("entropy", "Entropy analysis"),
            ):
                result = _as_mapping(data.static_analysis.results.get(key))
                status = _safe_status(result.get("status")) if result else "unavailable"
                if status not in ("ok", "empty", "completed"):
                    gaps.append(f"{name}: {_status(status)[0].lower()}.")
        reverse = data.reverse_engineering
        if reverse is not None:
            gaps += [
                f"Reverse engineering: {self._text(item.message)}"
                for item in [*reverse.errors, *reverse.warnings]
            ]
        protections = data.security_protections
        if protections is not None:
            gaps += [f"Protection checks: {self._text(item.message)}" for item in protections.errors]
            unknown = [
                _guide(item.name).name
                for item in protections.protections
                if item.status == "unknown"
            ]
            if unknown:
                gaps.append(f"Protections that could not be determined: {', '.join(unknown)}.")
        report = data.vulnerability_intelligence
        if report is not None:
            gaps += [
                f"Vulnerability intelligence: {self._text(item.message)}"
                for item in report.errors
            ]
        if data.upload_metadata.original_filename is None:
            gaps.append("The original file name was not stored, so it is shown as not available.")
        return list(dict.fromkeys(gaps))

    # ------------------------------------------------------------------- shared
    def _text(self, value: object) -> str:
        return limit_text(value, min(self.limits.max_text_characters, 1_200))

    def _numbered(self, data: CollectedReportData) -> list[tuple[str, VulnerabilityFinding]]:
        """Order findings by severity and rule, and give each a short reference."""
        report = data.vulnerability_intelligence
        if report is None:
            return []
        best: dict[tuple[str, str], int] = {}
        for item in report.findings:
            key = (item.severity, item.rule_id)
            best[key] = max(best.get(key, 0), item.confidence)
        ordered = sorted(
            report.findings,
            key=lambda item: (
                -SEVERITY_ORDER.get(item.severity, 0),
                -best[(item.severity, item.rule_id)],
                item.rule_id,
                -item.confidence,
                _entity(item) or "",
                item.finding_id,
            ),
        )
        return [
            (f"F-{index:02d}", item)
            for index, item in enumerate(ordered[: self.limits.max_findings], start=1)
        ]

    def _groups(
        self, data: CollectedReportData
    ) -> list[list[tuple[str, VulnerabilityFinding]]]:
        """Combine findings that share a rule and severity to avoid repeating text."""
        groups: dict[tuple[str, str], list[tuple[str, VulnerabilityFinding]]] = {}
        for reference, finding in self._numbered(data):
            groups.setdefault((finding.severity, finding.rule_id), []).append(
                (reference, finding)
            )
        return list(groups.values())

    @staticmethod
    def _filename(data: CollectedReportData, limit: int) -> str:
        name = data.upload_metadata.original_filename
        if name is None:
            return _UNAVAILABLE
        text = limit_text(name, limit)
        if data.upload_metadata.original_filename_truncated and "[shortened]" not in text:
            text += " [shortened]"
        return text

    @staticmethod
    def _file_kind(data: CollectedReportData) -> str:
        if data.file_format == "ELF":
            return "a Linux or Unix-like program file"
        flags = _integer((data.upload_metadata.pe_header or {}).get("characteristics"))
        if flags is not None and flags & 0x2000:  # IMAGE_FILE_DLL
            return "a Windows shared library (DLL)"
        return "a Windows program file"

    @staticmethod
    def _architecture(data: CollectedReportData) -> str:
        # For ELF files the upload metadata only stores the class ("64-bit"), so the
        # Module 3 machine type is preferred whenever it is available.
        reverse = data.reverse_engineering
        value = (reverse.architecture if reverse else None) or data.upload_metadata.architecture
        if not value:
            return _UNAVAILABLE
        return knowledge.ARCHITECTURES.get(value, limit_text(value, 80))

    @staticmethod
    def _component_message(data: CollectedReportData, name: str) -> str:
        return data.component_errors.get(name, f"{name} results are unavailable.")

    def _unavailable_section(
        self, story: list[Any], data: CollectedReportData, name: str
    ) -> list[Any]:
        story.append(
            callout(
                "Results not available",
                self._component_message(data, name)
                + " Nothing can be concluded from this gap.",
                "neutral",
            )
        )
        return story

    def _missing_result(self, name: str, result: Mapping[str, object] | None) -> list[Any]:
        message = _mapping(result.get("error")).get("message") if result else None
        return [
            callout(
                f"{name}: not available",
                (self._text(message) + " " if isinstance(message, str) else "")
                + "Nothing can be concluded from this gap.",
                "neutral",
            )
        ]


def _spread(
    items: list[tuple[str, str, object]], limit: int
) -> list[tuple[str, str, object]]:
    """Take examples from each kind in turn so one kind cannot fill the list."""
    queues: dict[str, list[tuple[str, str, object]]] = {kind: [] for kind in _STRING_PRIORITY}
    for item in items:
        queues[item[0]].append(item)
    chosen: list[tuple[str, str, object]] = []
    while len(chosen) < limit and any(queues.values()):
        for queue in queues.values():
            if queue and len(chosen) < limit:
                chosen.append(queue.pop(0))
    return sorted(chosen, key=lambda item: _STRING_PRIORITY.index(item[0]))


def _section_rows(
    result: Mapping[str, object], entropy: Mapping[str, object] | None
) -> list[dict[str, Any]]:
    """Join sections to entropy by position, because section names can repeat."""
    sections = [_mapping(item) for item in _as_sequence(result.get("sections"))]
    scores = [
        _mapping(item) for item in _as_sequence(entropy.get("sections") if entropy else None)
    ]
    names = [item.get("name") for item in scores]
    rows: list[dict[str, Any]] = []
    for index, item in enumerate(sections):
        name = item.get("name")
        score: Mapping[str, object] = {}
        if index < len(scores) and names[index] == name:
            score = scores[index]
        elif names.count(name) == 1:
            score = scores[names.index(name)]
        permissions = _mapping(item.get("permissions"))
        # A NOBITS section (such as .bss) reserves memory but stores nothing on disk.
        no_bits = item.get("section_type") == "SHT_NOBITS"
        measured = (_integer(score.get("analyzed_bytes")) or 0) > 0
        rows.append(
            {
                "name": str(name) if name else "(unnamed)",
                "address": item.get("virtual_address", item.get("address")),
                "virtual": item.get("virtual_size", item.get("size")),
                "raw": 0 if no_bits else item.get("raw_size", item.get("size")),
                "entropy": _number(score.get("entropy_bits_per_byte")) if measured else None,
                "read": permissions.get("read"),
                "write": permissions.get("write"),
                "execute": permissions.get("execute"),
            }
        )
    return rows


def _access(row: Mapping[str, Any]) -> str:
    return "".join(
        "?" if row[key] is None else letter if row[key] is True else "-"
        for key, letter in (("read", "R"), ("write", "W"), ("execute", "X"))
    )


def _yes_no(value: object) -> str:
    return "Yes" if value is True else "No" if value is False else "Not stated"


def _pseudocode(report: ReverseEngineeringReport) -> list[DecompiledFunction]:
    return [item for item in report.decompilation.functions if (item.pseudocode or "").strip()]


def _excerpt(
    instructions: list[Instruction], example: DecompiledFunction | None
) -> tuple[list[Instruction], str]:
    """Show the same function as the pseudocode example when its address is known."""
    start: int | None = None
    if example is not None and example.start_address is not None:
        start = next(
            (
                index
                for index, item in enumerate(instructions)
                if item.address == example.start_address
            ),
            None,
        )
    if example is None or start is None:
        return instructions[:_BODY_INSTRUCTIONS], "Example: first decoded instructions"
    excerpt: list[Instruction] = []
    for item in instructions[start : start + _BODY_INSTRUCTIONS]:
        excerpt.append(item)
        if item.mnemonic.startswith("ret"):
            break
    return excerpt, f"Example: start of {limit_text(example.name, 100)}"


def _explain(mnemonic: str) -> str:
    name = mnemonic.lower().split()[-1] if mnemonic.strip() else ""
    if name in _MNEMONICS:
        return _MNEMONICS[name]
    if name.startswith("j"):
        return "Continue elsewhere if a condition is met"
    return "Other processor operation"


def _evidence_shown(group: Sequence[object]) -> int:
    """Evidence entries per finding in section 7; the appendix lists the rest."""
    return 3 if len(group) > 1 else 6


def _entity(finding: VulnerabilityFinding) -> str | None:
    """Name the import or section a finding is about, using its own evidence."""
    for evidence in finding.evidence:
        if evidence.section_name:
            return limit_text(evidence.section_name, 80)
        if evidence.evidence_type in ("imported_symbol", "command_like_string"):
            match = re.search(r"(?:symbol |: )(['\"])(.+?)\1", evidence.detail)
            if match:
                return limit_text(match.group(2), 80)
    return None


def _finding_title(finding: VulnerabilityFinding) -> str:
    guide = knowledge.RULE_GUIDES.get(finding.rule_id)
    entity = _entity(finding) if guide and guide.entity_label != "Item" else None
    title = limit_text(finding.title, 300)
    return f"{title}: {entity}" if entity else title


def _verification(guide: knowledge.RuleGuide | None) -> str:
    if guide is not None:
        return guide.verify
    return (
        "Analyze the updated file with BinaryLens and confirm that this finding no longer "
        "appears."
    )


def _is_in_file(item: FunctionRecord) -> bool:
    """Import stubs are code in the file, unlike the imported functions they call."""
    return item.imported is not True or item.identification == "import_stub"


def _function_evidence(item: FunctionRecord) -> str:
    """Say how a function was identified, without overstating tool detection."""
    labels = {
        "symbol_name": "named in file",
        "tool_detected": "detected by Ghidra",
        "import_stub": "import stub",
    }
    return labels.get(item.identification or "", item.classification.replace("_", " "))


def _refs(group: Sequence[tuple[str, VulnerabilityFinding]]) -> str:
    """Render F-01, or F-01 to F-03 for consecutive references."""
    references = [reference for reference, _ in group]
    numbers = [int(reference[2:]) for reference in references]
    if len(references) > 2 and numbers == list(range(numbers[0], numbers[0] + len(numbers))):
        return f"{references[0]} to {references[-1]}"
    if len(references) > 8:
        return f"{', '.join(references[:6])} and {len(references) - 6} more"
    return ", ".join(references)


def _guide(name: str) -> knowledge.ProtectionGuide:
    return knowledge.PROTECTION_GUIDES.get(
        name,
        knowledge.ProtectionGuide(
            limit_text(name, 80).replace("_", " "),
            "BinaryLens has no plain-language description for this check.",
            "See the explanation from Module 4.",
            "Not described.",
        ),
    )


def _status(status: str) -> tuple[str, str]:
    return knowledge.STATUS_TEXT.get(status, ("Unknown", "neutral"))


def _status_line(status: str, detail: str) -> list[Any]:
    label = rich_text(_status(status)[0], BOLD)
    return [markup(f'<font name="{BOLD}">{label}.</font> {rich_text(detail)}', "cell")]


def _shown(
    noun: str, shown: int, total: int, result: Mapping[str, object] | None = None
) -> str:
    text = f"Displaying {shown:,} of {_count(total, noun)}."
    if result is not None and result.get("results_truncated") is True:
        text += " The analysis itself also reached a limit, so the file may contain more."
    return text


def _count(number: int, singular: str, plural: str | None = None) -> str:
    return f"{number:,} {singular if number == 1 else plural or singular + 's'}"


def _string_total(result: Mapping[str, object], strings: Sequence[object]) -> int:
    return max(_integer(result.get("count")) or 0, len(strings))


def _size(size: int, exact: bool = False) -> str:
    if size < 1024:
        return f"{size:,} bytes"
    value = f"{size / 1024:.1f} KB" if size < 1024 * 1024 else f"{size / 1024 / 1024:.1f} MB"
    return f"{value} ({size:,} bytes)" if exact else value


def _bytes(value: object) -> str:
    number = _integer(value)
    return "n/a" if number is None else f"{number:,}"


def _hex(value: object) -> str:
    number = _integer(value)
    return "n/a" if number is None else f"{number:#x}"


def _timestamp(value: object) -> str:
    number = _integer(value)
    if not number:
        return "Not set"
    try:
        moment = datetime.fromtimestamp(number, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "Not a valid date"
    return f"{moment:%d %B %Y, %H:%M} UTC (written by the build tool and not verified)"


def _capitalize(text: str) -> str:
    text = re.sub(r"^an? ", "", text)
    return text[0].upper() + text[1:]


def _integer(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _number(value: object) -> float | None:
    """Accept only a valid entropy value on the 0-8 scale."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 8:
        return abs(float(value))  # Uniform data is reported as -0.0.
    return None


def _failed(result: Mapping[str, object]) -> bool:
    # Anything that is not a known success counts as missing, never as "nothing found".
    return result.get("status") not in ("ok", "empty", "partial", "completed")


def _as_mapping(value: object) -> Mapping[str, object] | None:
    return cast(Mapping[str, object], value) if isinstance(value, Mapping) else None


def _mapping(value: object) -> Mapping[str, object]:
    return _as_mapping(value) or {}


def _as_sequence(value: object) -> list[object]:
    return list(cast(Sequence[object], value)) if isinstance(value, (list, tuple)) else []


def _safe_status(value: object) -> str:
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", value):
        return value
    return "unknown"
