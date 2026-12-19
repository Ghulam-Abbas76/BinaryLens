"""Secure sample resolution and orchestration for Module 4 checks."""

import logging
from typing import Literal

from app.security_protections.elf import ELFProtectionAnalyzer
from app.security_protections.models import (
    ProtectionAnalysisStatus,
    ProtectionFileFormat,
    ProtectionIssue,
    ProtectionResult,
    ProtectionStatus,
    ProtectionSummary,
    SecurityProtectionReport,
)
from app.security_protections.pe import PEProtectionAnalyzer
from app.services import upload_service
from app.static_analysis.manager import (
    AnalysisInputTooLargeError,
    AnalysisManager,
    SampleStorageError,
)

logger = logging.getLogger(__name__)

_STATUS_NAMES: tuple[ProtectionStatus, ...] = (
    "enabled",
    "disabled",
    "partial",
    "not_applicable",
    "not_present",
    "unknown",
)


class SecurityProtectionManager:
    """Resolve uploaded UUIDs and aggregate independent hardening checks."""

    def __init__(
        self,
        sample_resolver: AnalysisManager | None = None,
        pe_analyzer: PEProtectionAnalyzer | None = None,
        elf_analyzer: ELFProtectionAnalyzer | None = None,
    ) -> None:
        self._sample_resolver = sample_resolver or AnalysisManager()
        self._pe_analyzer = pe_analyzer or PEProtectionAnalyzer()
        self._elf_analyzer = elf_analyzer or ELFProtectionAnalyzer()

    def analyze(self, sample_id: str) -> SecurityProtectionReport:
        """Analyze a sample resolved only through Module 1's UUID storage."""
        sample_path, expected_format = self._sample_resolver.resolve_sample(sample_id)
        try:
            sample_size = sample_path.stat().st_size
        except OSError as exc:
            logger.exception("Could not inspect stored protection-analysis sample.")
            raise SampleStorageError(
                "Sample storage could not read the sample."
            ) from exc
        if sample_size > upload_service.MAX_UPLOAD_SIZE:
            raise AnalysisInputTooLargeError(
                "Sample exceeds the supported analysis size."
            )

        try:
            with sample_path.open("rb") as sample:
                header = sample.read(64)
        except OSError as exc:
            logger.exception("Could not read stored protection-analysis sample.")
            raise SampleStorageError(
                "Sample storage could not read the sample."
            ) from exc

        actual_format = self._detect_format(header)
        if actual_format == "unknown":
            return self._report(
                sample_id,
                "unknown",
                "unsupported",
                [],
                [
                    ProtectionIssue(
                        code="unsupported_format",
                        message="The stored sample is not a recognized PE or ELF file.",
                    )
                ],
            )
        if actual_format != expected_format:
            logger.warning(
                "Stored sample %s has a signature inconsistent with its extension.",
                sample_id,
            )
            return self._report(
                sample_id,
                actual_format,
                "unsupported",
                [],
                [
                    ProtectionIssue(
                        code="format_mismatch",
                        message=(
                            "The stored sample format does not match its validated "
                            "storage extension."
                        ),
                    )
                ],
            )

        analyzer = (
            self._pe_analyzer if actual_format == "PE" else self._elf_analyzer
        )
        try:
            protections, errors = analyzer.analyze(sample_path)
        except Exception:
            logger.exception(
                "Protection analyzer failed for sample %s.", sample_id
            )
            protections = self._failed_results(actual_format)
            errors = [
                ProtectionIssue(
                    code="analysis_failed",
                    message="Protection metadata could not be analyzed.",
                )
            ]

        status = self._overall_status(protections, errors)
        return self._report(
            sample_id, actual_format, status, protections, errors
        )

    @staticmethod
    def _detect_format(header: bytes) -> Literal["PE", "ELF", "unknown"]:
        if header.startswith(b"\x7fELF"):
            return "ELF"
        if header.startswith(b"MZ"):
            return "PE"
        return "unknown"

    @staticmethod
    def _overall_status(
        protections: list[ProtectionResult], errors: list[ProtectionIssue]
    ) -> ProtectionAnalysisStatus:
        if not errors:
            return "completed"
        if any(
            result.status != "unknown" and result.error_code is None
            for result in protections
        ):
            return "partial"
        return "failed"

    @staticmethod
    def _failed_results(
        file_format: Literal["PE", "ELF"]
    ) -> list[ProtectionResult]:
        names = (
            (
                "aslr",
                "dep_nx",
                "cfg",
                "safeseh",
                "stack_cookies",
                "high_entropy_va",
                "cet_compatibility",
            )
            if file_format == "PE"
            else (
                "pie",
                "nx_stack",
                "relro",
                "stack_canaries",
                "rpath",
                "runpath",
                "w_x_segments",
            )
        )
        return [
            ProtectionResult(
                name=name,
                file_format=file_format,
                status="unknown",
                explanation="The protection check could not be completed.",
                security_significance="This protection could not be assessed.",
                limitations=["No conclusion about whether the protection is enabled."],
                error_code="analysis_failed",
            )
            for name in names
        ]

    @classmethod
    def _report(
        cls,
        sample_id: str,
        file_format: ProtectionFileFormat,
        status: ProtectionAnalysisStatus,
        protections: list[ProtectionResult],
        errors: list[ProtectionIssue],
    ) -> SecurityProtectionReport:
        counts = {name: 0 for name in _STATUS_NAMES}
        for result in protections:
            counts[result.status] += 1
        return SecurityProtectionReport(
            sample_id=sample_id,
            file_format=file_format,
            status=status,
            summary=ProtectionSummary(**counts),
            protections=protections,
            errors=errors,
        )
