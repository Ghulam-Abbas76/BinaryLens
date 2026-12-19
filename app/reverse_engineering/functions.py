"""Symbol-derived function identification and executable code-region reporting."""

import logging
import struct
from pathlib import Path
from typing import Protocol, Sequence, cast

import pefile
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from app.reverse_engineering.metadata import BinaryMetadata
from app.reverse_engineering.models import (
    DisassemblyResult,
    FunctionAnalysisResult,
    FunctionRecord,
    HeuristicCodeRegion,
)

logger = logging.getLogger(__name__)
_MAX_FUNCTIONS = 5_000
_MAX_SYMBOLS_SCANNED = 100_000
_MAX_FUNCTION_NAME_LENGTH = 1_024


class _PEOptionalHeader(Protocol):
    ImageBase: int


class _PESection(Protocol):
    Name: bytes
    VirtualAddress: int
    Misc_VirtualSize: int
    SizeOfRawData: int


class _PEImportSymbol(Protocol):
    name: bytes | None
    ordinal: int


class _PEImportDescriptor(Protocol):
    dll: bytes
    imports: Sequence[_PEImportSymbol]


class _PEExportSymbol(Protocol):
    name: bytes | None
    ordinal: int
    address: int
    forwarder: bytes | None


class _PEExportDirectory(Protocol):
    symbols: Sequence[_PEExportSymbol]


class _PEImage(Protocol):
    OPTIONAL_HEADER: _PEOptionalHeader | None
    sections: Sequence[_PESection]

    def parse_data_directories(self, directories: list[int]) -> None: ...


class FunctionAnalysisError(RuntimeError):
    """Unexpected failure while reading function metadata."""


class FunctionAnalyzer:
    """Report export/symbol evidence without treating code regions as functions."""

    def analyze(
        self,
        sample_path: Path,
        metadata: BinaryMetadata,
        disassembly: DisassemblyResult,
    ) -> FunctionAnalysisResult:
        """Extract function symbols and separately list executable-section ranges."""
        try:
            if metadata.file_format == "PE":
                functions, scanned, truncated = self._analyze_pe(
                    sample_path, disassembly
                )
            else:
                functions, scanned, truncated = self._analyze_elf(
                    sample_path, disassembly
                )
        except FunctionAnalysisError:
            raise
        except Exception as exc:
            logger.exception("Unexpected function-symbol analysis failure.")
            raise FunctionAnalysisError("Function metadata could not be read.") from exc

        regions = [
            HeuristicCodeRegion(
                name=section.name,
                start_address=section.address,
                end_address=section.address + section.byte_size,
            )
            for section in metadata.sections
            if section.executable and section.byte_size > 0
        ]
        return FunctionAnalysisResult(
            status="partial" if truncated else "completed" if functions else "empty",
            functions=functions,
            heuristic_code_regions=regions,
            symbols_scanned=scanned,
            results_truncated=truncated,
        )

    def _analyze_pe(
        self,
        sample_path: Path,
        disassembly: DisassemblyResult,
    ) -> tuple[list[FunctionRecord], int, bool]:
        try:
            pe = cast(_PEImage, pefile.PE(name=str(sample_path), fast_load=True))
            export_directory = int(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"])
            import_directory = int(pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"])
            pe.parse_data_directories(
                directories=[export_directory, import_directory]
            )
            exports = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
            functions: list[FunctionRecord] = []
            scanned = 0
            truncated = False
            import_descriptors = cast(
                Sequence[_PEImportDescriptor],
                getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or [],
            )
            for descriptor in import_descriptors:
                library = _decode_pe_name(descriptor.dll)
                for imported_symbol in descriptor.imports:
                    scanned += 1
                    if len(functions) >= _MAX_FUNCTIONS:
                        truncated = True
                        break
                    name = (
                        _decode_pe_name(imported_symbol.name)
                        if imported_symbol.name is not None
                        else f"ordinal_{imported_symbol.ordinal}"
                    )
                    functions.append(
                        FunctionRecord(
                            name=name[:_MAX_FUNCTION_NAME_LENGTH],
                            start_address=None,
                            size_bytes=None,
                            end_address=None,
                            section=None,
                            instruction_count=None,
                            classification="symbol_derived",
                            source="pe_import",
                            imported=True,
                            exported=False,
                            library=library,
                        )
                    )
                    if len(name) > _MAX_FUNCTION_NAME_LENGTH:
                        truncated = True
                if truncated:
                    break

            exports = cast(
                _PEExportDirectory | None,
                getattr(pe, "DIRECTORY_ENTRY_EXPORT", None),
            )
            if exports is not None and not truncated:
                if pe.OPTIONAL_HEADER is None:
                    raise FunctionAnalysisError("PE optional header is missing.")
                image_base = int(pe.OPTIONAL_HEADER.ImageBase)
                for symbol in exports.symbols:
                    scanned += 1
                    if len(functions) >= _MAX_FUNCTIONS:
                        truncated = True
                        break
                    raw_name = symbol.name
                    name = (
                        _decode_pe_name(raw_name)
                        if raw_name is not None
                        else f"ordinal_{symbol.ordinal}"
                    )
                    if len(name) > _MAX_FUNCTION_NAME_LENGTH:
                        name = name[:_MAX_FUNCTION_NAME_LENGTH]
                        truncated = True
                    forwarder = getattr(symbol, "forwarder", None)
                    rva = int(symbol.address)
                    address = None if forwarder else image_base + rva
                    section_name = self._pe_section_for_rva(pe, rva)
                    functions.append(
                        FunctionRecord(
                            name=name,
                            start_address=address,
                            size_bytes=None,
                            end_address=None,
                            section=section_name,
                            instruction_count=self._instruction_count(
                                disassembly, address, None
                            ),
                            classification="symbol_derived",
                            source="pe_export",
                            imported=False,
                            exported=True,
                        )
                    )
                    if truncated:
                        break
        except (pefile.PEFormatError, struct.error, IndexError, ValueError, OverflowError) as exc:
            raise FunctionAnalysisError("PE export metadata is malformed.") from exc
        return functions, scanned, truncated

    def _analyze_elf(
        self,
        sample_path: Path,
        disassembly: DisassemblyResult,
    ) -> tuple[list[FunctionRecord], int, bool]:
        functions_by_key: dict[tuple[int, str], FunctionRecord] = {}
        scanned = 0
        truncated = False
        try:
            with sample_path.open("rb") as sample:
                elf = ELFFile(sample)
                relocatable = elf.header["e_type"] == "ET_REL"
                for section in elf.iter_sections():
                    if not isinstance(section, SymbolTableSection):
                        continue
                    table_name = str(section.name)
                    if table_name not in (".symtab", ".dynsym"):
                        continue
                    for symbol in section.iter_symbols():
                        if scanned >= _MAX_SYMBOLS_SCANNED:
                            truncated = True
                            break
                        scanned += 1
                        if symbol["st_info"]["type"] != "STT_FUNC":
                            continue
                        raw_name = str(symbol.name)
                        name = raw_name[:_MAX_FUNCTION_NAME_LENGTH]
                        if not name:
                            continue
                        if len(raw_name) > _MAX_FUNCTION_NAME_LENGTH:
                            truncated = True
                        section_index = symbol["st_shndx"]
                        is_imported = section_index in ("SHN_UNDEF", 0)
                        if is_imported and table_name != ".dynsym":
                            continue
                        section_name: str | None = None
                        section_address = 0
                        if isinstance(section_index, int) and not is_imported:
                            target_section = elf.get_section(section_index)
                            section_name = str(target_section.name)[:256]
                            section_address = int(target_section["sh_addr"])
                        value = int(symbol["st_value"])
                        address = (
                            None
                            if is_imported
                            else section_address + value
                            if relocatable
                            else value
                        )
                        raw_size = int(symbol["st_size"])
                        size = raw_size if raw_size > 0 and not is_imported else None
                        binding = str(symbol["st_info"]["bind"])
                        visibility = str(symbol["st_other"]["visibility"])
                        exported = (
                            table_name == ".dynsym"
                            and not is_imported
                            and binding in ("STB_GLOBAL", "STB_WEAK")
                            and visibility in ("STV_DEFAULT", "STV_PROTECTED")
                        )
                        if is_imported:
                            exported = False
                        record = FunctionRecord(
                            name=name,
                            start_address=address,
                            end_address=(
                                address + size
                                if address is not None and size is not None
                                else None
                            ),
                            size_bytes=size,
                            section=section_name,
                            instruction_count=self._instruction_count(
                                disassembly, address, size
                            ),
                            classification="symbol_derived",
                            source=f"elf_{table_name.lstrip('.')}",
                            imported=is_imported,
                            exported=exported,
                        )
                        key = (address or 0, name)
                        existing = functions_by_key.get(key)
                        if existing is None or (
                            existing.size_bytes is None and size is not None
                        ):
                            functions_by_key[key] = record
                    if truncated:
                        break
        except (ELFError, OSError, struct.error, IndexError, KeyError, ValueError) as exc:
            raise FunctionAnalysisError("ELF function symbols are malformed.") from exc

        functions = list(functions_by_key.values())
        functions.sort(key=lambda function: function.start_address or 0)
        if len(functions) > _MAX_FUNCTIONS:
            functions = functions[:_MAX_FUNCTIONS]
            truncated = True
        return functions, scanned, truncated

    @staticmethod
    def _pe_section_for_rva(pe: _PEImage, rva: int) -> str | None:
        for section in pe.sections:
            start = int(section.VirtualAddress)
            span = max(int(section.Misc_VirtualSize), int(section.SizeOfRawData))
            if start <= rva < start + span:
                return bytes(section.Name).split(b"\0", 1)[0].decode(
                    "ascii", errors="replace"
                )
        return None

    @staticmethod
    def _instruction_count(
        disassembly: DisassemblyResult, address: int | None, size: int | None
    ) -> int | None:
        if address is None or size is None:
            return None
        end_address = address + size
        return sum(
            address <= instruction.address < end_address
            for instruction in disassembly.instructions
        )


def _decode_pe_name(raw_name: bytes) -> str:
    return raw_name[:_MAX_FUNCTION_NAME_LENGTH].decode("utf-8", errors="replace")
