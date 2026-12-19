"""Extract bounded section metadata from PE and ELF samples."""

import logging
import struct
from pathlib import Path
from typing import Protocol, Sequence, cast

import pefile
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from app.services.upload_service import MAX_UPLOAD_SIZE
from app.static_analysis.interfaces import FileFormat

logger = logging.getLogger(__name__)

_MAX_SECTIONS = 4_096
_MAX_LOAD_SEGMENTS = 1_024
_MAX_SECTION_NAME_LENGTH = 1_024

_PE_MEM_EXECUTE = 0x20000000
_PE_MEM_READ = 0x40000000
_PE_MEM_WRITE = 0x80000000
_ELF_SHF_WRITE = 0x1
_ELF_SHF_ALLOC = 0x2
_ELF_SHF_EXECINSTR = 0x4
_ELF_PF_EXECUTE = 0x1
_ELF_PF_WRITE = 0x2
_ELF_PF_READ = 0x4


class _PESection(Protocol):
    """PE section attributes consumed from pefile's untyped API."""

    Name: bytes
    VirtualAddress: int
    Misc_VirtualSize: int
    SizeOfRawData: int
    Characteristics: int


class _PEImage(Protocol):
    sections: Sequence[_PESection]


class SectionAnalysisError(RuntimeError):
    """Raised when a section table cannot be safely read."""


class UnsupportedSectionFormatError(SectionAnalysisError):
    """Raised when section analysis receives an unsupported format."""


class SectionSampleTooLargeError(SectionAnalysisError):
    """Raised when a sample exceeds the analysis input limit."""


class SectionAnalyzer:
    """Extract section attributes without executing the sample."""

    name = "sections"

    def analyze(self, sample_path: Path, file_format: FileFormat) -> dict[str, object]:
        """Return section metadata and informational permission indicators."""
        if file_format not in ("PE", "ELF"):
            raise UnsupportedSectionFormatError(
                f"Unsupported file format for section analysis: {file_format}."
            )

        try:
            file_size = sample_path.stat().st_size
        except OSError as exc:
            raise SectionAnalysisError("Could not read the stored sample.") from exc
        if file_size > MAX_UPLOAD_SIZE:
            raise SectionSampleTooLargeError(
                "Stored sample exceeds the 25 MB size limit."
            )

        if file_format == "PE":
            return self._analyze_pe(sample_path)
        return self._analyze_elf(sample_path)

    def _analyze_pe(self, sample_path: Path) -> dict[str, object]:
        try:
            pe = cast(_PEImage, pefile.PE(name=str(sample_path), fast_load=True))
            sections: list[dict[str, object]] = []
            for section in pe.sections[:_MAX_SECTIONS]:
                characteristics = int(section.Characteristics)
                permissions: dict[str, bool | None] = {
                    "read": bool(characteristics & _PE_MEM_READ),
                    "write": bool(characteristics & _PE_MEM_WRITE),
                    "execute": bool(characteristics & _PE_MEM_EXECUTE),
                }
                indicators = self._permission_indicators(permissions)
                name = bytes(section.Name).split(b"\0", 1)[0].decode(
                    "ascii", errors="replace"
                )
                sections.append(
                    {
                        "name": name,
                        "virtual_address": int(section.VirtualAddress),
                        "virtual_size": int(section.Misc_VirtualSize),
                        "raw_size": int(section.SizeOfRawData),
                        "characteristics": characteristics,
                        "permissions": permissions,
                        "indicators": indicators,
                    }
                )
            truncated = len(pe.sections) > _MAX_SECTIONS
        except (pefile.PEFormatError, struct.error, IndexError, ValueError, OverflowError):
            logger.info("Malformed PE sample encountered during section analysis.")
            return self._result("PE", "malformed")
        except Exception as exc:
            logger.exception("Unexpected error parsing PE sections.")
            raise SectionAnalysisError("PE section parsing failed.") from exc

        return self._result(
            "PE",
            "truncated" if truncated else "ok" if sections else "empty",
            sections,
            results_truncated=truncated,
        )

    def _analyze_elf(self, sample_path: Path) -> dict[str, object]:
        try:
            with sample_path.open("rb") as sample:
                elf = ELFFile(sample)
                load_segments: list[tuple[int, int, int]] = []
                for segment in elf.iter_segments():
                    if segment["p_type"] != "PT_LOAD":
                        continue
                    load_segments.append(
                        (
                            int(segment["p_vaddr"]),
                            int(segment["p_vaddr"]) + int(segment["p_memsz"]),
                            int(segment["p_flags"]),
                        )
                    )
                    if len(load_segments) >= _MAX_LOAD_SEGMENTS:
                        break

                sections: list[dict[str, object]] = []
                results_truncated = False
                for section in elf.iter_sections():
                    if len(sections) >= _MAX_SECTIONS:
                        results_truncated = True
                        break

                    flags = int(section["sh_flags"])
                    address = int(section["sh_addr"])
                    size = int(section["sh_size"])
                    raw_name = str(section.name)
                    name = raw_name[:_MAX_SECTION_NAME_LENGTH]
                    name_truncated = len(raw_name) > _MAX_SECTION_NAME_LENGTH
                    segment_flags = self._find_load_segment_flags(
                        address, size, load_segments
                    )
                    permissions: dict[str, bool | None] = {
                        "read": (
                            bool(segment_flags & _ELF_PF_READ)
                            if segment_flags is not None
                            else None
                        ),
                        "write": (
                            bool(segment_flags & _ELF_PF_WRITE)
                            if segment_flags is not None
                            else bool(flags & _ELF_SHF_WRITE)
                        ),
                        "execute": (
                            bool(segment_flags & _ELF_PF_EXECUTE)
                            if segment_flags is not None
                            else bool(flags & _ELF_SHF_EXECINSTR)
                        ),
                    }
                    section_result: dict[str, object] = {
                        "name": name,
                        "section_type": str(section["sh_type"]),
                        "address": address,
                        "size": size,
                        "flags": flags,
                        "flag_names": self._elf_flag_names(flags),
                        "permissions": permissions,
                        "permissions_source": (
                            "program_segment"
                            if segment_flags is not None
                            else "section_flags"
                        ),
                        "indicators": self._permission_indicators(permissions),
                    }
                    if name_truncated:
                        section_result["name_truncated"] = True
                        results_truncated = True
                    sections.append(section_result)
                    if name_truncated:
                        break
        except (ELFError, struct.error, IndexError, KeyError, ValueError, OverflowError):
            logger.info("Malformed ELF sample encountered during section analysis.")
            return self._result("ELF", "malformed")
        except OSError as exc:
            raise SectionAnalysisError("Could not read the stored sample.") from exc
        except Exception as exc:
            logger.exception("Unexpected error parsing ELF sections.")
            raise SectionAnalysisError("ELF section parsing failed.") from exc

        return self._result(
            "ELF",
            "truncated" if results_truncated else "ok" if sections else "empty",
            sections,
            results_truncated=results_truncated,
        )

    @staticmethod
    def _find_load_segment_flags(
        address: int, size: int, segments: list[tuple[int, int, int]]
    ) -> int | None:
        """Return flags for a PT_LOAD segment that fully contains a section."""
        section_end = address + size
        for segment_start, segment_end, flags in segments:
            if address >= segment_start and section_end <= segment_end:
                return flags
        return None

    @staticmethod
    def _elf_flag_names(flags: int) -> list[str]:
        names: list[str] = []
        if flags & _ELF_SHF_WRITE:
            names.append("SHF_WRITE")
        if flags & _ELF_SHF_ALLOC:
            names.append("SHF_ALLOC")
        if flags & _ELF_SHF_EXECINSTR:
            names.append("SHF_EXECINSTR")
        return names

    @staticmethod
    def _permission_indicators(
        permissions: dict[str, bool | None],
    ) -> list[dict[str, str]]:
        """Flag writable-executable sections as informational observations."""
        if permissions["write"] and permissions["execute"]:
            return [
                {
                    "code": "writable_executable",
                    "severity": "informational",
                    "message": (
                        "Section is writable and executable; this is an observation "
                        "and is not a malware or vulnerability finding."
                    ),
                }
            ]
        return []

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
            "sections": sections or [],
            "count": len(sections or []),
            "results_truncated": results_truncated,
        }
