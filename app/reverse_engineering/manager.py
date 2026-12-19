"""Coordinate bounded disassembly, symbol analysis, and optional Ghidra work."""

import logging
import os
from dataclasses import dataclass

from app.reverse_engineering.disassembly import CapstoneDisassembler
from app.reverse_engineering.functions import FunctionAnalysisError, FunctionAnalyzer
from app.reverse_engineering.ghidra import GhidraRunner
from app.reverse_engineering.metadata import (
    BinaryMetadata,
    BinaryMetadataError,
    detect_binary_metadata,
)
from app.reverse_engineering.models import (
    AnalysisMessage,
    AnalysisStatus,
    DecompilationResult,
    DisassemblyResult,
    FunctionAnalysisResult,
    FunctionRecord,
    GhidraResult,
    ReverseEngineeringReport,
)
from app.services.upload_service import MAX_UPLOAD_SIZE
from app.static_analysis.manager import (
    AnalysisManager,
    AnalysisInputTooLargeError,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReverseEngineeringLimits:
    """Configurable request ceilings for instruction and byte processing."""

    max_instructions: int = 25_000
    max_processed_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        if not 1 <= self.max_instructions <= 250_000:
            raise ValueError("max_instructions must be between 1 and 250000.")
        if not 1 <= self.max_processed_bytes <= MAX_UPLOAD_SIZE:
            raise ValueError("max_processed_bytes must be between 1 byte and 25 MiB.")

    @classmethod
    def from_environment(cls) -> "ReverseEngineeringLimits":
        return cls(
            max_instructions=_read_limit(
                "BINARYLENS_RE_MAX_INSTRUCTIONS", 25_000, 1, 250_000
            ),
            max_processed_bytes=_read_limit(
                "BINARYLENS_RE_MAX_BYTES", 8 * 1024 * 1024, 1, MAX_UPLOAD_SIZE
            ),
        )


class ReverseEngineeringManager:
    """Resolve a stored sample and isolate failures among analysis components."""

    def __init__(
        self,
        limits: ReverseEngineeringLimits | None = None,
        sample_resolver: AnalysisManager | None = None,
        disassembler: CapstoneDisassembler | None = None,
        function_analyzer: FunctionAnalyzer | None = None,
        ghidra_runner: GhidraRunner | None = None,
    ) -> None:
        self.limits = limits or ReverseEngineeringLimits.from_environment()
        self._sample_resolver = sample_resolver or AnalysisManager()
        self._disassembler = disassembler or CapstoneDisassembler(
            max_instructions=self.limits.max_instructions,
            max_processed_bytes=self.limits.max_processed_bytes,
        )
        self._function_analyzer = function_analyzer or FunctionAnalyzer()
        self._ghidra_runner = ghidra_runner or GhidraRunner()

    def analyze(self, sample_id: str) -> ReverseEngineeringReport:
        """Analyze a sample resolved only by its canonical stored UUID."""
        sample_path, file_format = self._sample_resolver.resolve_sample(sample_id)
        try:
            if sample_path.stat().st_size > MAX_UPLOAD_SIZE:
                raise AnalysisInputTooLargeError(
                    "Sample exceeds the supported analysis size."
                )
        except OSError as exc:
            logger.exception("Could not inspect stored sample %s.", sample_id)
            raise AnalysisInputTooLargeError(
                "Sample storage could not read the sample."
            ) from exc

        errors: list[AnalysisMessage] = []
        warnings: list[AnalysisMessage] = []
        metadata: BinaryMetadata | None = None
        try:
            metadata = detect_binary_metadata(sample_path, file_format)
            architecture = metadata.architecture
            bitness = metadata.bitness
            endianness = metadata.endianness
        except BinaryMetadataError:
            logger.info("Sample %s has malformed or unsupported headers.", sample_id)
            architecture = None
            bitness = None
            endianness = None
            errors.append(
                AnalysisMessage(
                    code="binary_metadata_unavailable",
                    message="Binary architecture metadata could not be read.",
                )
            )

        if metadata is None:
            disassembly = _failed_disassembly(self.limits)
            symbol_analysis = FunctionAnalysisResult(status="failed")
        else:
            try:
                disassembly = self._disassembler.analyze(sample_path, metadata)
            except Exception:
                logger.exception("Capstone disassembly failed for sample %s.", sample_id)
                disassembly = _failed_disassembly(self.limits)
                errors.append(
                    AnalysisMessage(
                        code="disassembly_failed",
                        message="Machine-code disassembly could not be completed.",
                    )
                )
            try:
                symbol_analysis = self._function_analyzer.analyze(
                    sample_path, metadata, disassembly
                )
            except FunctionAnalysisError:
                logger.exception("Function metadata failed for sample %s.", sample_id)
                symbol_analysis = FunctionAnalysisResult(status="failed")
                errors.append(
                    AnalysisMessage(
                        code="function_analysis_failed",
                        message="Function metadata could not be read.",
                    )
                )

        try:
            ghidra, decompilation = self._ghidra_runner.analyze(
                sample_path, sample_id, metadata
            )
        except Exception:
            logger.exception("Ghidra analysis failed for sample %s.", sample_id)
            ghidra = GhidraResult(
                available=False,
                status="failed",
                error=AnalysisMessage(
                    code="ghidra_failed",
                    message="Ghidra analysis could not be completed.",
                ),
            )
            decompilation = DecompilationResult(status="failed")

        combined_functions = _merge_functions(
            symbol_analysis.functions, ghidra.functions
        )
        symbol_status = symbol_analysis.status
        symbol_analysis = symbol_analysis.model_copy(
            update={
                "functions": combined_functions,
                "status": _combined_function_status(symbol_status, ghidra),
            }
        )
        if ghidra.error is not None:
            if ghidra.status in ("failed", "unsupported"):
                errors.append(ghidra.error)
            else:
                warnings.append(ghidra.error)
        if disassembly.status in ("partial", "unsupported", "empty"):
            warnings.append(
                AnalysisMessage(
                    code=f"disassembly_{disassembly.status}",
                    message=_disassembly_message(disassembly.status),
                )
            )
        if symbol_status in ("partial", "empty", "unsupported"):
            warnings.append(
                AnalysisMessage(
                    code=f"function_analysis_{symbol_status}",
                    message=_function_message(symbol_status),
                )
            )
        if decompilation.output_truncated:
            warnings.append(
                AnalysisMessage(
                    code="decompilation_truncated",
                    message="Pseudocode output was truncated to the configured limit.",
                )
            )

        # Finding no code is only a complete answer when no function was found either.
        disassembly_incomplete = disassembly.status == "empty" and bool(
            ghidra.functions
        )
        statuses: list[AnalysisStatus] = [
            "partial" if disassembly_incomplete else disassembly.status,
            symbol_analysis.status,
            ghidra.status,
            decompilation.status,
        ]
        overall_status = _overall_status(statuses)
        return ReverseEngineeringReport(
            sample_id=sample_id,
            file_format=file_format,
            architecture=architecture,
            bitness=bitness,
            endianness=endianness,
            status=overall_status,
            disassembly=disassembly,
            function_analysis=symbol_analysis,
            ghidra=ghidra,
            decompilation=decompilation,
            errors=errors,
            warnings=warnings,
        )


def _failed_disassembly(limits: ReverseEngineeringLimits) -> DisassemblyResult:
    return DisassemblyResult(
        status="failed",
        instruction_count=0,
        processed_bytes=0,
        max_instructions=limits.max_instructions,
        max_processed_bytes=limits.max_processed_bytes,
    )


def _merge_functions(
    symbol_functions: list[FunctionRecord],
    confirmed_functions: list[FunctionRecord],
) -> list[FunctionRecord]:
    merged: dict[tuple[int | None, str], FunctionRecord] = {}
    for function in symbol_functions + confirmed_functions:
        key = (function.start_address, function.name)
        existing = merged.get(key)
        if existing is None:
            merged[key] = function
        elif function.classification == "confirmed":
            merged[key] = function.model_copy(
                update={
                    "exported": existing.exported,
                    "imported": function.imported,
                    "section": function.section or existing.section,
                }
            )
    return sorted(
        merged.values(),
        key=lambda function: (
            function.start_address is None,
            function.start_address or 0,
            function.name,
        ),
    )


def _combined_function_status(
    symbol_status: AnalysisStatus, ghidra: GhidraResult
) -> AnalysisStatus:
    """Describe the merged list, which may hold Ghidra functions without symbols."""
    if not ghidra.functions:
        return symbol_status
    if symbol_status in ("failed", "unsupported", "unavailable"):
        return "partial"
    if symbol_status == "empty":
        return "partial" if ghidra.output_truncated else "completed"
    return symbol_status


def _overall_status(statuses: list[AnalysisStatus]) -> AnalysisStatus:
    useful = {"completed", "partial", "empty"}
    if any(status in useful for status in statuses):
        if all(status in ("completed", "empty") for status in statuses):
            return "completed"
        return "partial"
    if "failed" in statuses:
        return "failed"
    if "unsupported" in statuses:
        return "unsupported"
    return "unavailable"


def _disassembly_message(status: str) -> str:
    return {
        "partial": "Some executable bytes could not be decoded or were not processed.",
        "unsupported": "Capstone disassembly supports x86 and x86-64 only.",
        "empty": "No decodable executable-section instructions were found.",
    }.get(status, "Disassembly did not complete.")


def _function_message(status: str) -> str:
    return {
        "partial": "Function metadata was truncated by configured analysis limits.",
        "empty": "No function symbols or exports were found.",
        "unsupported": "Function metadata is unavailable for this format.",
    }.get(status, "Function metadata was not available.")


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
