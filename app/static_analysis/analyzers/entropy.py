"""Calculate bounded per-section Shannon entropy for PE and ELF samples."""

import logging
import math
import struct
from collections import Counter
from pathlib import Path
from typing import Protocol, Sequence, cast

import pefile
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from app.services.upload_service import MAX_UPLOAD_SIZE
from app.static_analysis.interfaces import FileFormat

logger = logging.getLogger(__name__)

_MAX_SECTIONS = 4_096
_MAX_TOTAL_ANALYZED_BYTES = MAX_UPLOAD_SIZE
_MAX_SECTION_NAME_LENGTH = 1_024


class _PESection(Protocol):
    """PE section attributes consumed from pefile's untyped API."""

    Name: bytes
    SizeOfRawData: int

    def get_data(self, length: int) -> bytes: ...


class _PEImage(Protocol):
    sections: Sequence[_PESection]


class EntropyAnalysisError(RuntimeError):
    """Raised when section entropy cannot safely be calculated."""


class UnsupportedEntropyFormatError(EntropyAnalysisError):
    """Raised when entropy analysis receives an unsupported format."""


class EntropySampleTooLargeError(EntropyAnalysisError):
    """Raised when a sample exceeds the analysis input limit."""


def calculate_shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte on a 0-to-8 scale.

    Empty data has entropy 0.0. For non-empty data the score is
    ``-sum(p * log2(p))`` across byte values, so uniform random-like data
    approaches 8 bits per byte.
    """
    if not data:
        return 0.0

    total = len(data)
    return -sum(
        (count / total) * math.log2(count / total)
        for count in Counter(data).values()
    )


class EntropyAnalyzer:
    """Calculate section entropy without executing the sample."""

    name = "entropy"

    def analyze(self, sample_path: Path, file_format: FileFormat) -> dict[str, object]:
        """Return section byte counts and entropy scores."""
        if file_format not in ("PE", "ELF"):
            raise UnsupportedEntropyFormatError(
                f"Unsupported file format for entropy analysis: {file_format}."
            )

        try:
            file_size = sample_path.stat().st_size
        except OSError as exc:
            raise EntropyAnalysisError("Could not read the stored sample.") from exc
        if file_size > MAX_UPLOAD_SIZE:
            raise EntropySampleTooLargeError(
                "Stored sample exceeds the 25 MB size limit."
            )

        if file_format == "PE":
            return self._analyze_pe(sample_path)
        return self._analyze_elf(sample_path)

    def _analyze_pe(self, sample_path: Path) -> dict[str, object]:
        try:
            pe = cast(_PEImage, pefile.PE(name=str(sample_path), fast_load=True))
            results: list[dict[str, object]] = []
            results_truncated = len(pe.sections) > _MAX_SECTIONS
            remaining_budget = _MAX_TOTAL_ANALYZED_BYTES
            for section in pe.sections[:_MAX_SECTIONS]:
                name = bytes(section.Name).split(b"\0", 1)[0].decode(
                    "ascii", errors="replace"
                )
                declared_size = int(section.SizeOfRawData)
                if declared_size > remaining_budget:
                    results_truncated = True
                    if remaining_budget == 0:
                        break
                analyzed_size = min(declared_size, remaining_budget)
                try:
                    section_data = section.get_data(length=analyzed_size)
                    if len(section_data) != analyzed_size:
                        results.append(
                            self._malformed_section(name, len(section_data))
                        )
                        continue
                except (IndexError, struct.error, ValueError):
                    results.append(self._malformed_section(name, 0))
                    continue
                results.append(
                    self._section_result(
                        name, section_data, truncated=analyzed_size < declared_size
                    )
                )
                remaining_budget -= len(section_data)
                if remaining_budget == 0 and len(pe.sections) > len(results):
                    results_truncated = True
                    break
        except (pefile.PEFormatError, struct.error, IndexError, ValueError, OverflowError):
            logger.info("Malformed PE sample encountered during entropy analysis.")
            return self._result("PE", "malformed")
        except Exception as exc:
            logger.exception("Unexpected error parsing PE section entropy.")
            raise EntropyAnalysisError("PE entropy analysis failed.") from exc

        return self._aggregate_result("PE", results, results_truncated)

    def _analyze_elf(self, sample_path: Path) -> dict[str, object]:
        try:
            file_size = sample_path.stat().st_size
            with sample_path.open("rb") as sample:
                elf = ELFFile(sample)
                results: list[dict[str, object]] = []
                results_truncated = False
                remaining_budget = _MAX_TOTAL_ANALYZED_BYTES
                section_count = elf.num_sections()
                for section_index, section in enumerate(elf.iter_sections()):
                    if len(results) >= _MAX_SECTIONS:
                        results_truncated = True
                        break

                    raw_name = str(section.name)
                    name = raw_name[:_MAX_SECTION_NAME_LENGTH]
                    name_truncated = len(raw_name) > _MAX_SECTION_NAME_LENGTH
                    if section["sh_type"] == "SHT_NOBITS":
                        results.append(
                            self._section_result(
                                name, b"", name_truncated=name_truncated
                            )
                        )
                        if name_truncated:
                            results_truncated = True
                            break
                        continue

                    declared_size = int(section["sh_size"])
                    section_offset = int(section["sh_offset"])
                    if section_offset + declared_size > file_size:
                        results.append(self._malformed_section(name, 0))
                        continue
                    if declared_size > remaining_budget:
                        results_truncated = True
                        if remaining_budget == 0:
                            break
                    analyzed_size = min(declared_size, remaining_budget)
                    try:
                        sample.seek(section_offset)
                        section_data = sample.read(analyzed_size)
                        if len(section_data) != analyzed_size:
                            results.append(
                                self._malformed_section(name, len(section_data))
                            )
                            continue
                    except (OSError, ELFError, IndexError, struct.error, ValueError):
                        results.append(self._malformed_section(name, 0))
                        continue
                    results.append(
                        self._section_result(
                            name,
                            section_data,
                            truncated=analyzed_size < declared_size,
                            name_truncated=name_truncated,
                        )
                    )
                    remaining_budget -= len(section_data)
                    if name_truncated:
                        results_truncated = True
                        break
                    if remaining_budget == 0:
                        results_truncated = section_index + 1 < section_count
                        break
        except (ELFError, struct.error, IndexError, KeyError, ValueError, OverflowError):
            logger.info("Malformed ELF sample encountered during entropy analysis.")
            return self._result("ELF", "malformed")
        except OSError as exc:
            raise EntropyAnalysisError("Could not read the stored sample.") from exc
        except Exception as exc:
            logger.exception("Unexpected error parsing ELF section entropy.")
            raise EntropyAnalysisError("ELF entropy analysis failed.") from exc

        return self._aggregate_result("ELF", results, results_truncated)

    @staticmethod
    def _section_result(
        name: str,
        data: bytes,
        truncated: bool = False,
        name_truncated: bool = False,
    ) -> dict[str, object]:
        count = len(data)
        return {
            "name": name,
            "status": "partial" if truncated else "ok" if count else "empty",
            "analyzed_bytes": count,
            "entropy_bits_per_byte": round(calculate_shannon_entropy(data), 6),
            "truncated": truncated,
            "name_truncated": name_truncated,
        }

    @staticmethod
    def _malformed_section(name: str, available_bytes: int) -> dict[str, object]:
        return {
            "name": name,
            "status": "failed",
            "analyzed_bytes": available_bytes,
            "entropy_bits_per_byte": None,
            "truncated": False,
            "error": {
                "code": "malformed_section_data",
                "message": "Section data is incomplete or could not be read.",
            },
        }

    @staticmethod
    def _aggregate_result(
        file_format: FileFormat,
        sections: list[dict[str, object]],
        results_truncated: bool,
    ) -> dict[str, object]:
        failed_count = sum(section["status"] == "failed" for section in sections)
        analyzed_count = 0
        for section in sections:
            analyzed_bytes = section.get("analyzed_bytes")
            if (
                section.get("status") in ("ok", "partial")
                and isinstance(analyzed_bytes, int)
                and analyzed_bytes > 0
            ):
                analyzed_count += 1
        if failed_count and analyzed_count:
            status = "partial"
        elif failed_count:
            status = "malformed"
        elif results_truncated:
            status = "truncated"
        else:
            status = "ok" if analyzed_count else "empty"
        return EntropyAnalyzer._result(
            file_format,
            status,
            sections,
            results_truncated=results_truncated,
        )

    @staticmethod
    def _result(
        file_format: FileFormat,
        status: str,
        sections: list[dict[str, object]] | None = None,
        results_truncated: bool = False,
    ) -> dict[str, object]:
        return {
            "file_format": file_format,
            "status": status,
            "scale": "0-8 bits per byte",
            "sections": sections or [],
            "count": len(sections or []),
            "results_truncated": results_truncated,
        }
