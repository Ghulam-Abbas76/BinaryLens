"""Collect existing analysis results and coordinate PDF generation."""

import logging
from collections.abc import Callable
from datetime import datetime, timezone
from typing import TypeVar
from uuid import uuid4

from app.reverse_engineering.manager import ReverseEngineeringManager
from app.security_protections.manager import SecurityProtectionManager
from app.services.report_generation.collector import (
    ReportMetadataError,
    collect_file_metadata,
)
from app.services.report_generation.models import (
    CollectedReportData,
    GeneratedReport,
    ReportLimits,
)
from app.services.report_generation.pdf_generator import PDFReportGenerator
from app.services.upload_service import MAX_UPLOAD_SIZE
from app.services.vulnerability_intelligence.manager import (
    VulnerabilityIntelligenceManager,
)
from app.static_analysis.manager import (
    AnalysisInputTooLargeError,
    AnalysisManager,
)

logger = logging.getLogger(__name__)

_STATIC_COMPONENT = "module_2_static_analysis"
_REVERSE_COMPONENT = "module_3_reverse_engineering"
_PROTECTION_COMPONENT = "module_4_security_protections"
_ReportT = TypeVar("_ReportT")


class ReportGenerationError(RuntimeError):
    """Raised when required sample data or PDF output cannot be produced."""


class ReportGenerationManager:
    """Resolve samples by UUID, reuse Modules 2–5, and build a PDF in memory."""

    def __init__(
        self,
        sample_resolver: AnalysisManager | None = None,
        static_manager: AnalysisManager | None = None,
        reverse_engineering_manager: ReverseEngineeringManager | None = None,
        security_protection_manager: SecurityProtectionManager | None = None,
        vulnerability_intelligence_manager: VulnerabilityIntelligenceManager | None = None,
        pdf_generator: PDFReportGenerator | None = None,
        limits: ReportLimits | None = None,
    ) -> None:
        resolver = sample_resolver or AnalysisManager()
        self._sample_resolver = resolver
        self._static_manager = static_manager or resolver
        self._reverse_engineering_manager = reverse_engineering_manager or (
            ReverseEngineeringManager(sample_resolver=resolver)
        )
        self._security_protection_manager = security_protection_manager or (
            SecurityProtectionManager(sample_resolver=resolver)
        )
        self._vulnerability_intelligence_manager = (
            vulnerability_intelligence_manager
            or VulnerabilityIntelligenceManager(
                sample_resolver=resolver,
                static_manager=self._static_manager,
                reverse_engineering_manager=self._reverse_engineering_manager,
                security_protection_manager=self._security_protection_manager,
            )
        )
        self.limits = limits or ReportLimits.from_environment()
        self._pdf_generator = pdf_generator or PDFReportGenerator(self.limits)

    def generate(self, sample_id: str) -> GeneratedReport:
        """Create a report without accepting or exposing arbitrary filesystem paths."""
        sample_path, file_format = self._sample_resolver.resolve_sample(sample_id)
        try:
            sample_size = sample_path.stat().st_size
        except OSError as exc:
            logger.exception("Could not inspect the resolved sample for a report.")
            raise ReportGenerationError(
                "The stored sample could not be read."
            ) from exc
        if sample_size > MAX_UPLOAD_SIZE:
            raise AnalysisInputTooLargeError(
                "Sample exceeds the supported analysis size."
            )

        try:
            size_bytes, sha256, upload_metadata = (
                collect_file_metadata(sample_path, sample_id)
            )
        except ReportMetadataError as exc:
            raise ReportGenerationError(
                "Required sample metadata could not be collected."
            ) from exc

        component_errors: dict[str, str] = {}
        static_report = self._collect_component(
            "Static analysis",
            self._static_manager.analyze,
            sample_id,
            component_errors,
        )
        reverse_report = self._collect_component(
            "Reverse engineering",
            self._reverse_engineering_manager.analyze,
            sample_id,
            component_errors,
        )
        protection_report = self._collect_component(
            "Security protection",
            self._security_protection_manager.analyze,
            sample_id,
            component_errors,
        )
        component_reports: dict[str, object | None] = {
            _STATIC_COMPONENT: static_report,
            _REVERSE_COMPONENT: reverse_report,
            _PROTECTION_COMPONENT: protection_report,
        }
        try:
            vulnerability_report = (
                self._vulnerability_intelligence_manager.analyze(
                    sample_id,
                    component_reports=component_reports,
                )
            )
        except Exception:
            logger.exception(
                "Vulnerability intelligence could not be collected for sample %s.",
                sample_id,
            )
            vulnerability_report = None
            component_errors["Vulnerability intelligence"] = (
                "Vulnerability intelligence could not be collected."
            )

        report_data = CollectedReportData(
            report_id=str(uuid4()),
            generated_at=datetime.now(timezone.utc),
            sample_id=sample_id,
            file_format=file_format,
            size_bytes=size_bytes,
            sha256=sha256,
            upload_metadata=upload_metadata,
            static_analysis=static_report,
            reverse_engineering=reverse_report,
            security_protections=protection_report,
            vulnerability_intelligence=vulnerability_report,
            component_errors=component_errors,
        )
        try:
            pdf_content = self._pdf_generator.generate(report_data)
        except Exception as exc:
            logger.exception("PDF report generation failed for sample %s.", sample_id)
            raise ReportGenerationError(
                "The security report could not be generated."
            ) from exc
        return GeneratedReport(report_id=report_data.report_id, content=pdf_content)

    @staticmethod
    def _collect_component(
        display_name: str,
        analyze: Callable[[str], _ReportT],
        sample_id: str,
        errors: dict[str, str],
    ) -> _ReportT | None:
        """Isolate a single report's failure and retain other module results."""
        try:
            return analyze(sample_id)
        except Exception:
            logger.exception(
                "%s results could not be collected for sample %s.",
                display_name,
                sample_id,
            )
            errors[display_name] = f"{display_name} results are unavailable."
            return None
