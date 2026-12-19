"""Tests for bounded PDF security reports and the report download endpoint."""

import hashlib
import json
import re
from dataclasses import replace
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from typing import Any, Protocol, cast
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from reportlab.platypus import Paragraph

from app.api.routes import reports as report_route
from app.main import app
from app.reverse_engineering.manager import ReverseEngineeringManager
from app.reverse_engineering.models import (
    AnalysisMessage,
    DecompilationResult,
    DisassemblyResult,
    FunctionAnalysisResult,
    GhidraResult,
    Instruction,
    ReverseEngineeringReport,
)
from app.security_protections.manager import SecurityProtectionManager
from app.security_protections.models import (
    ProtectionResult,
    ProtectionSummary,
    SecurityProtectionReport,
)
from app.services import upload_service
from app.services.report_generation import components, knowledge
from app.services.report_generation.collector import collect_file_metadata
from app.services.report_generation.manager import ReportGenerationManager
from app.services.report_generation.models import (
    CollectedReportData,
    ReportLimits,
)
from app.services.report_generation.collector import StoredUploadMetadata
from app.services.report_generation.pdf_generator import PDFReportGenerator
from app.services.vulnerability_intelligence import rules
from app.services.vulnerability_intelligence.models import (
    FindingEvidence,
    VulnerabilityFinding,
    VulnerabilityIntelligenceReport,
    VulnerabilitySummary,
)
from app.static_analysis.manager import AnalysisManager
from app.static_analysis.models import AnalysisReport
from binary_fixtures import build_elf, build_pe

class _TestClient(Protocol):
    def get(self, url: str) -> Response: ...

    def post(self, url: str, **kwargs: object) -> Response: ...


client = cast(_TestClient, TestClient(app))


def _static_report(sample_id: str, file_format: str) -> AnalysisReport:
    return AnalysisReport(
        sample_id=sample_id,
        file_format=file_format,  # type: ignore[arg-type]
        status="completed",
        results={
            "strings": {
                "status": "ok",
                "count": 2,
                "strings": [
                    {
                        "text": "safe sample string",
                        "offset": 32,
                        "encoding": "ASCII",
                    },
                    {
                        "text": "<script>alert('x')</script> &",
                        "offset": 64,
                        "encoding": "ASCII",
                    },
                ],
                "results_truncated": False,
            },
            "imported_functions": {
                "status": "ok",
                "imports": [
                    {"name": "CreateFileW", "library": "KERNEL32.dll", "ordinal": None}
                ],
                "results_truncated": False,
            },
            "sections": {
                "status": "ok",
                "sections": [
                    {
                        "name": ".text",
                        "virtual_address": 4096,
                        "address": 4096,
                        "virtual_size": 2,
                        "raw_size": 2,
                        "size": 2,
                        "permissions": {"read": True, "write": False, "execute": True},
                    }
                ],
                "results_truncated": False,
            },
            "entropy": {
                "status": "ok",
                "sections": [
                    {"name": ".text", "entropy_bits_per_byte": 1.0}
                ],
            },
        },
    )


def _reverse_report(sample_id: str, file_format: str) -> ReverseEngineeringReport:
    return ReverseEngineeringReport(
        sample_id=sample_id,
        file_format=file_format,  # type: ignore[arg-type]
        architecture="x86" if file_format == "PE" else "x86_64",
        bitness=32 if file_format == "PE" else 64,
        endianness="little",
        status="partial",
        disassembly=DisassemblyResult(
            status="completed",
            instruction_count=2,
            processed_bytes=2,
            max_instructions=25_000,
            max_processed_bytes=8 * 1024 * 1024,
            instructions=[
                Instruction(address=4096, mnemonic="nop", operands="", bytes="90"),
                Instruction(address=4097, mnemonic="ret", operands="", bytes="c3"),
            ],
        ),
        function_analysis=FunctionAnalysisResult(status="empty"),
        ghidra=GhidraResult(
            available=False,
            status="unavailable",
            error=AnalysisMessage(
                code="ghidra_not_configured",
                message="Ghidra is not configured.",
            ),
        ),
        decompilation=DecompilationResult(status="unavailable"),
    )


def _protection_report(sample_id: str, file_format: str) -> SecurityProtectionReport:
    protection_name = "aslr" if file_format == "PE" else "nx_stack"
    return SecurityProtectionReport(
        sample_id=sample_id,
        file_format=file_format,  # type: ignore[arg-type]
        status="completed",
        summary=ProtectionSummary(unknown=1),
        protections=[
            ProtectionResult(
                name=protection_name,
                file_format=file_format,  # type: ignore[arg-type]
                status="unknown",
                evidence=["Metadata was unavailable."],
                explanation="The protection could not be determined.",
                security_significance="This protection could not be assessed.",
                limitations=["Unknown does not mean disabled."],
            )
        ],
    )


def _vulnerability_report(
    sample_id: str, file_format: str
) -> VulnerabilityIntelligenceReport:
    return VulnerabilityIntelligenceReport(
        sample_id=sample_id,
        file_format=file_format,  # type: ignore[arg-type]
        status="completed",
        overall_risk="Informational",
        summary=VulnerabilitySummary(
            total_findings=0,
            findings_by_severity={
                "Critical": 0,
                "High": 0,
                "Medium": 0,
                "Low": 0,
                "Informational": 0,
            },
        ),
    )


def _report_data(
    file_format: str = "PE",
    *,
    original_filename: str | None = "sample.exe",
    static_analysis: AnalysisReport | None = None,
    reverse_engineering: ReverseEngineeringReport | None = None,
    protections: SecurityProtectionReport | None = None,
    intelligence: VulnerabilityIntelligenceReport | None = None,
) -> CollectedReportData:
    sample_id = str(uuid4())
    return CollectedReportData(
        report_id=str(uuid4()),
        generated_at=datetime.now(timezone.utc),
        sample_id=sample_id,
        file_format=file_format,  # type: ignore[arg-type]
        size_bytes=128,
        sha256=hashlib.sha256(b"sample").hexdigest(),
        upload_metadata=StoredUploadMetadata(
            original_filename=original_filename,
            architecture="x86" if file_format == "PE" else "x86_64",
        ),
        static_analysis=static_analysis or _static_report(sample_id, file_format),
        reverse_engineering=reverse_engineering or _reverse_report(sample_id, file_format),
        security_protections=protections or _protection_report(sample_id, file_format),
        vulnerability_intelligence=intelligence or _vulnerability_report(sample_id, file_format),
    )


class _StaticManager(AnalysisManager):
    def __init__(self, file_format: str, fail: bool = False) -> None:
        self.file_format = file_format
        self.fail = fail
        self.calls = 0

    def analyze(self, sample_id: str) -> AnalysisReport:
        self.calls += 1
        if self.fail:
            raise RuntimeError("private sample path must not be returned")
        return _static_report(sample_id, self.file_format)


class _ReverseManager(ReverseEngineeringManager):
    def __init__(self, file_format: str) -> None:
        self.file_format = file_format
        self.calls = 0

    def analyze(self, sample_id: str) -> ReverseEngineeringReport:
        self.calls += 1
        return _reverse_report(sample_id, self.file_format)


class _ProtectionManager(SecurityProtectionManager):
    def __init__(self, file_format: str) -> None:
        self.file_format = file_format
        self.calls = 0

    def analyze(self, sample_id: str) -> SecurityProtectionReport:
        self.calls += 1
        return _protection_report(sample_id, self.file_format)


class _CapturingGenerator(PDFReportGenerator):
    def __init__(self, limits: ReportLimits | None = None) -> None:
        super().__init__(limits or ReportLimits())
        self.data: CollectedReportData | None = None

    def generate(self, data: CollectedReportData) -> bytes:
        self.data = data
        return b"%PDF-1.4\n"

    def appendix_strings(self, value: object) -> list[Any]:
        return self._appendix_strings(value)

    def appendix(self, data: CollectedReportData) -> list[Any]:
        return self._technical_appendix(data)

    def protections(self, data: CollectedReportData) -> list[Any]:
        return self._protection_assessment(data)

    def recommendations(self, data: CollectedReportData) -> list[Any]:
        return self._recommendations(data)

    def story(self, data: CollectedReportData) -> list[Any]:
        return self._story(data)


def _story_text(items: object) -> str:
    """Collect the visible text of nested flowables, with markup removed."""
    if isinstance(items, (list, tuple)):
        return "\n".join(_story_text(item) for item in cast(list[object], items))
    if isinstance(items, Paragraph):
        return unescape(re.sub(r"<[^>]+>", "", items.text)).replace("\xa0", " ")
    if isinstance(items, str):
        return items
    parts = [
        _story_text(getattr(items, name))
        for name in ("_cellvalues", "_content", "title", "label", "severity")
        if getattr(items, name, None)
    ]
    return "\n".join(parts)


def _finding(
    number: int,
    severity: str = "Medium",
    rule_id: str = "VI-PROTECT-ASLR",
    confidence: int = 85,
) -> VulnerabilityFinding:
    return VulnerabilityFinding(
        finding_id=f"vi-{number:020d}",
        rule_name="Rule",
        title=f"Finding title {number}",
        category="missing_security_protection",
        evidence_quality="strong",
        requires_manual_review=True,
        source_module="module_4_security_protections",
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,
        status="requires_manual_review",
        description="Description from Module 5.",
        evidence=[
            FindingEvidence(
                source_module="module_4_security_protections",
                evidence_type="protection_status",
                detail="Flag missing.",
            )
        ],
        impact="Impact from Module 5.",
        recommendation=f"Recommendation {number}.",
        severity_reason="Reason from Module 5.",
        source_modules=["module_4_security_protections"],
        rule_id=rule_id,
    )


def _intelligence(findings: list[VulnerabilityFinding]) -> VulnerabilityIntelligenceReport:
    counts = {name: 0 for name in ("Critical", "High", "Medium", "Low", "Informational")}
    for finding in findings:
        counts[finding.severity] += 1
    return VulnerabilityIntelligenceReport(
        sample_id=str(uuid4()),
        file_format="PE",
        status="completed",
        overall_risk=next((name for name in counts if counts[name]), "Informational"),  # type: ignore[arg-type]
        findings=findings,
        summary=VulnerabilitySummary(
            total_findings=len(findings), findings_by_severity=counts  # type: ignore[arg-type]
        ),
    )


class _FailingGenerator(PDFReportGenerator):
    def generate(self, data: CollectedReportData) -> bytes:
        _ = data
        raise RuntimeError("private path D:\\internal\\sample")


@pytest.fixture
def samples_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    return tmp_path


def _install_report_manager(
    monkeypatch: pytest.MonkeyPatch,
    file_format: str,
    *,
    static_fail: bool = False,
    generator: PDFReportGenerator | None = None,
) -> ReportGenerationManager:
    resolver = AnalysisManager()
    static_manager = _StaticManager(file_format, fail=static_fail)
    reverse_manager = _ReverseManager(file_format)
    protection_manager = _ProtectionManager(file_format)
    manager = ReportGenerationManager(
        sample_resolver=resolver,
        static_manager=static_manager,
        reverse_engineering_manager=reverse_manager,
        security_protection_manager=protection_manager,
        pdf_generator=generator,
    )
    monkeypatch.setattr(report_route, "report_manager", manager)
    return manager


@pytest.mark.parametrize(
    ("file_format", "filename", "content"),
    [
        ("PE", "benign.exe", build_pe()),
        ("ELF", "benign.elf", build_elf()),
    ],
)
def test_report_endpoint_returns_pdf_for_pe_and_elf(
    samples_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    file_format: str,
    filename: str,
    content: bytes,
) -> None:
    assert samples_dir.is_dir()
    _install_report_manager(monkeypatch, file_format)
    upload = client.post(
        "/upload",
        files={"file": (filename, content, "application/octet-stream")},
    )
    assert upload.status_code == 201
    sample_id = _sample_id(upload)

    response = client.get(f"/samples/{sample_id}/report")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.content.startswith(b"%PDF-")
    assert response.headers["content-disposition"] == (
        f'attachment; filename="BinaryLens_Security_Report_{sample_id}.pdf"'
    )
    assert response.headers["x-report-id"]
    assert response.headers["cache-control"] == "no-store"


def test_report_route_rejects_invalid_and_missing_sample_ids(
    samples_dir: Path,
) -> None:
    assert samples_dir.is_dir()
    assert client.get("/samples/not-a-uuid/report").status_code == 400
    missing = client.get(f"/samples/{uuid4()}/report")
    assert missing.status_code == 404
    assert _response_detail(missing) == "Sample was not found."


def test_report_metadata_uses_uuid_sidecar_and_hashes_actual_bytes(
    samples_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_report_manager(monkeypatch, "PE")
    content = build_pe()
    upload = client.post(
        "/upload",
        files={"file": ("untrusted <name>.exe", content, "application/octet-stream")},
    )
    sample_id = _sample_id(upload)
    sample_path = samples_dir / f"{sample_id}.exe"

    size, digest, metadata = collect_file_metadata(sample_path, sample_id)

    assert size == len(content)
    assert digest == hashlib.sha256(content).hexdigest()
    assert metadata.original_filename == "untrusted <name>.exe"
    assert metadata.original_filename_truncated is False
    persisted = json.loads(
        (samples_dir / f"{sample_id}.metadata.json").read_text(encoding="utf-8")
    )
    assert persisted["original_filename"] == "untrusted <name>.exe"
    assert persisted["detected_format"] == "PE"
    assert persisted["sha256"] == digest


def test_missing_optional_results_still_produce_a_valid_pdf() -> None:
    data = _report_data(
        original_filename=None,
        static_analysis=AnalysisReport(
            sample_id=str(uuid4()),
            file_format="PE",
            status="partial",
            results={},
        ),
        reverse_engineering=None,
        protections=None,
        intelligence=None,
    )

    content = PDFReportGenerator().generate(data)

    assert content.startswith(b"%PDF-")


def test_partial_upstream_failure_keeps_other_results_and_is_reused(
    samples_dir: Path,
) -> None:
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}.elf").write_bytes(build_elf())
    static_manager = _StaticManager("ELF", fail=True)
    reverse_manager = _ReverseManager("ELF")
    protection_manager = _ProtectionManager("ELF")
    capture = _CapturingGenerator()
    resolver = AnalysisManager()
    manager = ReportGenerationManager(
        sample_resolver=resolver,
        static_manager=static_manager,
        reverse_engineering_manager=reverse_manager,
        security_protection_manager=protection_manager,
        pdf_generator=capture,
    )

    generated = manager.generate(sample_id)

    assert generated.content.startswith(b"%PDF-")
    assert static_manager.calls == 1
    assert reverse_manager.calls == 1
    assert protection_manager.calls == 1
    assert capture.data is not None
    assert capture.data.static_analysis is None
    assert capture.data.reverse_engineering is not None
    assert capture.data.security_protections is not None
    assert capture.data.vulnerability_intelligence is not None
    assert capture.data.vulnerability_intelligence.status == "partial"
    assert (
        capture.data.vulnerability_intelligence.components[
            "module_2_static_analysis"
        ].status
        == "failed"
    )


def test_empty_findings_are_reported_without_invented_recommendations() -> None:
    data = _report_data(
        intelligence=_vulnerability_report(str(uuid4()), "PE")
    )
    generator = PDFReportGenerator()

    content = generator.generate(data)
    inspector = _CapturingGenerator()
    recommendations = inspector.recommendations(data)

    assert content.startswith(b"%PDF-")
    assert any(
        isinstance(item, Paragraph)
        and "No finding-specific recommendations" in item.text
        for item in recommendations
    )


def test_report_limits_bound_strings_and_disassembly_display() -> None:
    data = _report_data()
    assert data.static_analysis is not None
    assert data.reverse_engineering is not None
    string_result = data.static_analysis.results["strings"]
    string_result["count"] = 5
    string_result["strings"] = [
        {"text": "string one"},
        {"text": "string two"},
        {"text": "string three"},
        {"text": "string four"},
        {"text": "string five"},
    ]
    generator = _CapturingGenerator(
        ReportLimits(
            max_strings=2,
            max_string_characters=64,
            max_disassembly_instructions=1,
        )
    )

    strings = _story_text(generator.appendix_strings(string_result))
    appendix = _story_text(generator.appendix(data))

    assert "Displaying 2 of 5 strings" in strings
    assert "string two" in strings
    assert "string three" not in strings
    assert "Displaying 1 of 2 instructions" in appendix
    assert "1 omitted" in appendix


def test_unicode_malformed_and_markup_text_are_safe() -> None:
    data = _report_data()
    assert data.static_analysis is not None
    data.static_analysis.results["strings"]["strings"] = [
        {
            "text": "café 中 😀 <script>alert('x')</script> &\x00\ud800",
            "offset": 8,
            "encoding": "Unicode",
        }
    ]
    generator = PDFReportGenerator()
    paragraph = components.para("<script> &")

    content = generator.generate(data)

    assert paragraph.text == "&lt;script&gt; &amp;"
    assert content.startswith(b"%PDF-")


def test_report_generation_failure_returns_safe_http_error(
    samples_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_report_manager(
        monkeypatch,
        "PE",
        generator=_FailingGenerator(),
    )
    upload = client.post(
        "/upload",
        files={"file": ("failure.exe", build_pe(), "application/octet-stream")},
    )
    sample_id = _sample_id(upload)

    response = client.get(f"/samples/{sample_id}/report")

    assert response.status_code == 500
    assert _response_detail(response) == "The security report could not be generated."
    assert "internal" not in response.text
    assert samples_dir.is_dir()


def test_tables_contain_values_instead_of_object_dumps() -> None:
    data = _report_data(intelligence=_intelligence([_finding(1), _finding(2, "Low")]))

    text = _story_text(_CapturingGenerator().story(data))

    assert "safe sample string" in text
    assert "CreateFileW" in text
    assert "KERNEL32.dll" in text
    for dump in ("Paragraph(", "ParaFrag", "ParaLines", "caseSensitive", "object at 0x"):
        assert dump not in text


def test_report_contains_every_numbered_section_and_stays_short() -> None:
    data = _report_data(intelligence=_intelligence([_finding(1)]))

    headings = [
        item.number
        for item in _CapturingGenerator().story(data)
        if isinstance(item, components.SectionHeading)
    ]
    content = PDFReportGenerator(ReportLimits()).generate(data)
    pages = len(re.findall(rb"/Type\s*/Page\b", content))

    assert headings == list(range(1, 12))
    assert 8 <= pages <= 25


def test_severity_confidence_and_identifiers_come_from_module_5() -> None:
    findings = [
        _finding(1, "Low", confidence=41),
        _finding(2, "High", "VI-FUTURE-RULE", 73),
        _finding(3, "Medium", confidence=62),
    ]
    data = _report_data(intelligence=_intelligence(findings))

    text = _story_text(_CapturingGenerator().story(data))

    assert "Overall risk: High" in text
    for finding in findings:
        assert finding.finding_id in text
        assert finding.recommendation in text
    recommendations = _story_text(_CapturingGenerator().recommendations(data))
    positions = [recommendations.index(f"Finding title {number}") for number in (2, 3, 1)]
    assert positions == sorted(positions)


def test_unknown_protection_is_never_shown_as_disabled() -> None:
    text = _story_text(_CapturingGenerator().protections(_report_data()))

    assert "Unknown" in text
    assert "Disabled" not in text


def test_failed_components_are_listed_and_not_read_as_clean() -> None:
    data = replace(
        _report_data(),
        static_analysis=None,
        reverse_engineering=None,
        security_protections=None,
        vulnerability_intelligence=None,
        component_errors={"Static analysis": "Static analysis results are unavailable."},
    )

    text = _story_text(_CapturingGenerator().story(data))

    assert "Overall risk: not available" in text
    assert "must not be read as a clean result" in " ".join(text.split())
    for name in (
        "Static analysis",
        "Reverse engineering",
        "Security protection",
        "Vulnerability intelligence",
    ):
        assert f"{name} results are unavailable." in text
    assert PDFReportGenerator().generate(data).startswith(b"%PDF-")


def test_failed_analyzer_is_not_reported_as_zero_results() -> None:
    data = _report_data()
    assert data.static_analysis is not None
    data.static_analysis.results["strings"] = {
        "status": "failed",
        "error": {"message": "The extractor stopped."},
    }

    text = _story_text(_CapturingGenerator().story(data))

    assert "Text search: not available" in text
    assert "The extractor stopped." in text
    assert "0 pieces" not in text


def test_entropy_is_matched_by_position_when_section_names_repeat() -> None:
    sections = [{"name": "dup", "raw_size": 300}, {"name": "dup", "raw_size": 400}]
    scores = [
        {"name": "dup", "entropy_bits_per_byte": 1.5, "analyzed_bytes": 300},
        {"name": "dup", "entropy_bits_per_byte": 6.5, "analyzed_bytes": 400},
    ]
    data = _report_data()
    assert data.static_analysis is not None
    data.static_analysis.results["sections"]["sections"] = sections
    data.static_analysis.results["entropy"]["sections"] = scores

    text = _story_text(_CapturingGenerator().appendix(data))

    assert text.index("1.500") < text.index("6.500")


def test_elf_report_names_the_processor_instead_of_the_elf_class() -> None:
    data = _report_data("ELF")
    data = replace(
        data,
        upload_metadata=StoredUploadMetadata(
            original_filename="tool.elf", architecture="64-bit"
        ),
    )

    assert "x86-64 (64-bit Intel and AMD processors)" in _story_text(
        _CapturingGenerator().story(data)
    )


def test_long_and_unbroken_values_fit_the_page() -> None:
    data = _report_data(
        original_filename="報告 " + "x" * 400 + ".exe",
        intelligence=_intelligence(
            [_finding(number, "Low").model_copy(update={"title": "T" * 900}) for number in range(40)]
        ),
    )
    assert data.static_analysis is not None
    data.static_analysis.results["strings"]["strings"] = [
        {"text": "A" * 4_000, "offset": index, "encoding": "ASCII"} for index in range(80)
    ]
    limits = ReportLimits(max_string_characters=4_096)

    assert PDFReportGenerator(limits).generate(data).startswith(b"%PDF-")


def test_explanations_cover_every_rule_and_use_the_module_5_threshold() -> None:
    assert {rule.rule_id for rule in rules.defined_rules()} <= set(knowledge.RULE_GUIDES)
    assert knowledge.HIGH_ENTROPY_THRESHOLD == getattr(rules, "_HIGH_ENTROPY_THRESHOLD")


def _sample_id(response: Response) -> str:
    payload: object = response.json()
    assert isinstance(payload, dict)
    sample_id = cast(dict[str, object], payload).get("sample_id")
    assert isinstance(sample_id, str)
    return sample_id


def _response_detail(response: Response) -> str:
    payload: object = response.json()
    assert isinstance(payload, dict)
    detail = cast(dict[str, object], payload).get("detail")
    assert isinstance(detail, str)
    return detail
