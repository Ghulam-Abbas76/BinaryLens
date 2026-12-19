"""Sample resolution and orchestration for static analysis components."""

import logging
from pathlib import Path
from uuid import UUID

from app.services import upload_service
from app.static_analysis.analyzers import (
    EntropyAnalyzer,
    ImportedFunctionsAnalyzer,
    SectionAnalyzer,
    StringsAnalyzer,
)
from app.static_analysis.interfaces import (
    Analyzer,
    AnalyzerNotImplementedError,
    FileFormat,
)
from app.static_analysis.models import AnalysisReport
from app.static_analysis.analyzers.strings import (
    SampleTooLargeError,
    StringsExtractionError,
    UnsupportedStringFormatError,
)
from app.static_analysis.analyzers.imported_functions import (
    ImportedFunctionsAnalysisError,
    ImportedFunctionsSampleTooLargeError,
    UnsupportedImportedFunctionsFormatError,
)
from app.static_analysis.analyzers.sections import (
    SectionAnalysisError,
    SectionSampleTooLargeError,
    UnsupportedSectionFormatError,
)
from app.static_analysis.analyzers.entropy import (
    EntropyAnalysisError,
    EntropySampleTooLargeError,
    UnsupportedEntropyFormatError,
)

logger = logging.getLogger(__name__)

_SAMPLE_EXTENSIONS: dict[str, FileFormat] = {
    ".exe": "PE",
    ".dll": "PE",
    ".sys": "PE",
    ".elf": "ELF",
}


class InvalidSampleIDError(ValueError):
    """The supplied sample identifier is not a canonical UUID."""


class SampleNotFoundError(LookupError):
    """No stored sample exists for the supplied UUID."""


class SampleStorageError(RuntimeError):
    """The sample store could not safely resolve a stored sample."""


class AnalysisNotImplementedError(RuntimeError):
    """Raised until the requested analysis components are implemented."""


class AnalysisInputTooLargeError(ValueError):
    """The stored sample exceeds the size limit accepted by analyzers."""


class UnsupportedAnalysisFormatError(ValueError):
    """An analyzer was asked to process an unsupported file format."""


class AnalysisExecutionError(RuntimeError):
    """A static analyzer could not read or process its input."""


class AnalysisManager:
    """Resolve samples and aggregate the independent analyzer results."""

    def __init__(self, analyzers: tuple[Analyzer, ...] | None = None) -> None:
        self._analyzers = analyzers or (
            StringsAnalyzer(),
            ImportedFunctionsAnalyzer(),
            SectionAnalyzer(),
            EntropyAnalyzer(),
        )

    def resolve_sample(self, sample_id: str) -> tuple[Path, FileFormat]:
        """Resolve a canonical UUID only to a file contained in the sample store."""
        try:
            canonical_id = str(UUID(sample_id))
        except ValueError as exc:
            raise InvalidSampleIDError("Sample ID must be a UUID.") from exc
        if canonical_id != sample_id:
            raise InvalidSampleIDError("Sample ID must be a canonical UUID.")

        try:
            sample_root = upload_service.SAMPLES_DIR.resolve(strict=True)
        except OSError as exc:
            logger.exception("Could not access the configured sample directory.")
            raise SampleStorageError("Sample storage is unavailable.") from exc

        matches: list[tuple[Path, FileFormat]] = []
        for extension, file_format in _SAMPLE_EXTENSIONS.items():
            candidate = sample_root / f"{canonical_id}{extension}"
            try:
                resolved_candidate = candidate.resolve(strict=True)
            except FileNotFoundError:
                continue
            except (OSError, RuntimeError) as exc:
                logger.exception("Could not safely resolve a stored sample path.")
                raise SampleStorageError("Sample storage could not resolve the sample.") from exc

            try:
                resolved_candidate.relative_to(sample_root)
            except ValueError as exc:
                logger.warning("Stored sample path escaped the sample directory.")
                raise SampleNotFoundError("Sample was not found.") from exc

            if resolved_candidate.is_file():
                matches.append((resolved_candidate, file_format))

        if len(matches) > 1:
            logger.error("Multiple stored files share sample ID %s.", canonical_id)
            raise SampleStorageError("Sample ID does not resolve to a unique file.")
        if not matches:
            raise SampleNotFoundError("Sample was not found.")

        return matches[0]

    def analyze(self, sample_id: str) -> AnalysisReport:
        """Run registered analyzers and aggregate their structured results."""
        sample_path, file_format = self.resolve_sample(sample_id)
        try:
            sample_size = sample_path.stat().st_size
        except OSError as exc:
            logger.exception("Could not inspect stored sample %s.", sample_id)
            raise SampleStorageError("Sample storage could not read the sample.") from exc
        if sample_size > upload_service.MAX_UPLOAD_SIZE:
            raise AnalysisInputTooLargeError(
                "Sample exceeds the supported analysis size."
            )

        results: dict[str, dict[str, object]] = {}
        unimplemented_analyzers: list[str] = []

        for analyzer in self._analyzers:
            try:
                raw_result = analyzer.analyze(sample_path, file_format)
                results[analyzer.name] = self._normalize_result(
                    analyzer.name, raw_result
                )
            except AnalyzerNotImplementedError as exc:
                logger.info(
                    "Analysis for sample %s is unavailable: %s is not implemented.",
                    sample_id,
                    analyzer.name,
                )
                unimplemented_analyzers.append(analyzer.name)
                results[analyzer.name] = self._error_result(
                    "unsupported",
                    "analyzer_not_implemented",
                    "This analysis is not available.",
                )
            except (
                SampleTooLargeError,
                ImportedFunctionsSampleTooLargeError,
                SectionSampleTooLargeError,
                EntropySampleTooLargeError,
            ):
                logger.warning("Sample %s exceeds analyzer size limits.", sample_id)
                results[analyzer.name] = self._error_result(
                    "failed",
                    "sample_too_large",
                    "Sample exceeds the supported analysis size.",
                )
            except (
                UnsupportedStringFormatError,
                UnsupportedImportedFunctionsFormatError,
                UnsupportedSectionFormatError,
                UnsupportedEntropyFormatError,
            ):
                logger.info(
                    "Analyzer %s does not support the sample format.", analyzer.name
                )
                results[analyzer.name] = self._error_result(
                    "unsupported",
                    "unsupported_format",
                    "This analyzer does not support the sample format.",
                )
                unimplemented_analyzers.append(analyzer.name)
            except (
                StringsExtractionError,
                ImportedFunctionsAnalysisError,
                SectionAnalysisError,
                EntropyAnalysisError,
            ):
                logger.exception(
                    "Analyzer %s failed for sample %s.", analyzer.name, sample_id
                )
                results[analyzer.name] = self._error_result(
                    "failed",
                    "analysis_failed",
                    "Analyzer could not process the sample.",
                )
            except Exception:
                logger.exception(
                    "Unexpected error in analyzer %s for sample %s.",
                    analyzer.name,
                    sample_id,
                )
                results[analyzer.name] = self._error_result(
                    "failed",
                    "analysis_failed",
                    "Analyzer could not process the sample.",
                )

        statuses = [result["status"] for result in results.values()]
        complete_statuses = {"ok", "empty"}
        successful_statuses = complete_statuses | {"partial"}
        if statuses and all(status in complete_statuses for status in statuses):
            report_status = "completed"
        elif any(status in successful_statuses for status in statuses):
            report_status = "partial"
        else:
            report_status = "failed"

        return AnalysisReport(
            sample_id=sample_id,
            file_format=file_format,
            status=report_status,
            results=results,
            unimplemented_analyzers=unimplemented_analyzers,
        )

    @classmethod
    def _normalize_result(
        cls, analyzer_name: str, raw_result: dict[str, object]
    ) -> dict[str, object]:
        """Add a common result status while retaining analyzer-specific fields."""
        result = dict(raw_result)
        raw_status = result.get("status")

        if raw_status == "no_imports":
            result["parser_status"] = raw_status
            result["status"] = "empty"
        elif raw_status == "malformed":
            result["parser_status"] = raw_status
            result["status"] = "failed"
            result["error"] = {
                "code": "malformed_sample",
                "message": "The sample could not be parsed.",
            }
        elif raw_status == "truncated":
            result["parser_status"] = raw_status
            result["status"] = "partial"
        elif raw_status in ("ok", "empty", "partial", "failed", "unsupported"):
            result["status"] = raw_status
        elif analyzer_name == "strings":
            count = result.get("count")
            result["status"] = "empty" if count == 0 else "ok"
        else:
            result["status"] = "ok"
        return result

    @staticmethod
    def _error_result(
        status: str, code: str, message: str
    ) -> dict[str, object]:
        """Create a safe analyzer error result without exposing exception details."""
        return {
            "status": status,
            "error": {"code": code, "message": message},
        }
