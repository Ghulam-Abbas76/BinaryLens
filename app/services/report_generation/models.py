"""Typed data structures shared by the report collector and PDF renderer."""

from dataclasses import dataclass, field
from datetime import datetime
import logging
import os

from app.reverse_engineering.models import ReverseEngineeringReport
from app.security_protections.models import SecurityProtectionReport
from app.services.report_generation.collector import StoredUploadMetadata
from app.services.vulnerability_intelligence.models import (
    VulnerabilityIntelligenceReport,
)
from app.static_analysis.interfaces import FileFormat
from app.static_analysis.models import AnalysisReport

logger = logging.getLogger(__name__)


def _new_component_errors() -> dict[str, str]:
    return {}


@dataclass(frozen=True)
class ReportLimits:
    """Configurable ceilings for potentially large report sections."""

    max_strings: int = 60
    max_string_characters: int = 300
    max_imports: int = 120
    max_sections: int = 64
    max_disassembly_instructions: int = 80
    max_functions: int = 60
    max_pseudocode_characters: int = 5_000
    max_findings: int = 200
    max_evidence_per_finding: int = 12
    max_text_characters: int = 4_000
    max_output_bytes: int = 20 * 1024 * 1024

    def __post_init__(self) -> None:
        bounds = (
            ("max_strings", self.max_strings, 1, 2_000),
            ("max_string_characters", self.max_string_characters, 1, 4_096),
            ("max_imports", self.max_imports, 1, 5_000),
            ("max_sections", self.max_sections, 1, 4_096),
            ("max_disassembly_instructions", self.max_disassembly_instructions, 1, 5_000),
            ("max_functions", self.max_functions, 1, 1_000),
            ("max_pseudocode_characters", self.max_pseudocode_characters, 1, 100_000),
            ("max_findings", self.max_findings, 1, 1_000),
            ("max_evidence_per_finding", self.max_evidence_per_finding, 1, 32),
            ("max_text_characters", self.max_text_characters, 1, 20_000),
            ("max_output_bytes", self.max_output_bytes, 1_024, 100 * 1024 * 1024),
        )
        for name, value, minimum, maximum in bounds:
            if not minimum <= value <= maximum:
                raise ValueError(f"{name} must be between {minimum} and {maximum}.")

    @classmethod
    def from_environment(cls) -> "ReportLimits":
        """Read bounded report-output controls from BinaryLens environment values."""
        defaults = cls()
        return cls(
            max_strings=_read_limit("BINARYLENS_REPORT_MAX_STRINGS", defaults.max_strings, 1, 2_000),
            max_string_characters=_read_limit(
                "BINARYLENS_REPORT_MAX_STRING_CHARS",
                defaults.max_string_characters,
                1,
                4_096,
            ),
            max_imports=_read_limit("BINARYLENS_REPORT_MAX_IMPORTS", defaults.max_imports, 1, 5_000),
            max_sections=_read_limit("BINARYLENS_REPORT_MAX_SECTIONS", defaults.max_sections, 1, 4_096),
            max_disassembly_instructions=_read_limit(
                "BINARYLENS_REPORT_MAX_INSTRUCTIONS",
                defaults.max_disassembly_instructions,
                1,
                5_000,
            ),
            max_functions=_read_limit("BINARYLENS_REPORT_MAX_FUNCTIONS", defaults.max_functions, 1, 1_000),
            max_pseudocode_characters=_read_limit(
                "BINARYLENS_REPORT_MAX_PSEUDOCODE_CHARS",
                defaults.max_pseudocode_characters,
                1,
                100_000,
            ),
            max_findings=_read_limit("BINARYLENS_REPORT_MAX_FINDINGS", defaults.max_findings, 1, 1_000),
            max_evidence_per_finding=_read_limit(
                "BINARYLENS_REPORT_MAX_EVIDENCE",
                defaults.max_evidence_per_finding,
                1,
                32,
            ),
            max_text_characters=_read_limit(
                "BINARYLENS_REPORT_MAX_TEXT_CHARS",
                defaults.max_text_characters,
                1,
                20_000,
            ),
            max_output_bytes=_read_limit(
                "BINARYLENS_REPORT_MAX_OUTPUT_BYTES",
                defaults.max_output_bytes,
                1_024,
                100 * 1024 * 1024,
            ),
        )


@dataclass(frozen=True)
class CollectedReportData:
    """One report's metadata and the actual Module 2–5 API model results."""

    report_id: str
    generated_at: datetime
    sample_id: str
    file_format: FileFormat
    size_bytes: int
    sha256: str
    upload_metadata: StoredUploadMetadata = field(default_factory=StoredUploadMetadata)
    static_analysis: AnalysisReport | None = None
    reverse_engineering: ReverseEngineeringReport | None = None
    security_protections: SecurityProtectionReport | None = None
    vulnerability_intelligence: VulnerabilityIntelligenceReport | None = None
    component_errors: dict[str, str] = field(default_factory=_new_component_errors)


@dataclass(frozen=True)
class GeneratedReport:
    """PDF bytes and the generated identifier used in response headers."""

    report_id: str
    content: bytes


def _read_limit(name: str, default: int, minimum: int, maximum: int) -> int:
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    try:
        value = int(raw_value)
    except ValueError:
        logger.warning("Ignoring invalid integer configuration for %s.", name)
        return default
    if not minimum <= value <= maximum:
        logger.warning("Ignoring out-of-range configuration for %s.", name)
        return default
    return value
