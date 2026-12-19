"""Extract imported PE functions and ELF dynamic symbols without execution."""

import logging
import struct
from pathlib import Path
from typing import Protocol, cast

import pefile
from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection, DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import StringTableSection, SymbolTableSection

from app.services.upload_service import MAX_UPLOAD_SIZE
from app.static_analysis.interfaces import FileFormat

logger = logging.getLogger(__name__)

_MAX_IMPORTS = 10_000
_MAX_IMPORT_ENTRIES_SCANNED = 50_000
_MAX_ELF_SECTIONS_SCANNED = 4_096
_MAX_DYNAMIC_SYMBOLS_SCANNED = 50_000
_MAX_SHARED_LIBRARIES = 512
_MAX_RELOCATIONS = 50_000
_MAX_DYNAMIC_TAGS_SCANNED = 50_000
_MAX_IMPORTED_NAME_LENGTH = 1_024


class _PEDataDirectoryParser(Protocol):
    """Typed boundary for pefile's parser method, which has no bundled stubs."""

    def parse_data_directories(self, directories: list[int]) -> None: ...


class ImportedFunctionsAnalysisError(RuntimeError):
    """Raised when an import parser unexpectedly fails."""


class UnsupportedImportedFunctionsFormatError(ImportedFunctionsAnalysisError):
    """Raised when analysis is requested for an unsupported binary format."""


class ImportedFunctionsSampleTooLargeError(ImportedFunctionsAnalysisError):
    """Raised when a stored sample exceeds the upload size limit."""


class ImportedFunctionsAnalyzer:
    """Extract PE imports and undefined ELF dynamic symbols."""

    name = "imported_functions"

    def analyze(self, sample_path: Path, file_format: FileFormat) -> dict[str, object]:
        """Return imported-symbol observations for a validated PE or ELF sample."""
        if file_format not in ("PE", "ELF"):
            raise UnsupportedImportedFunctionsFormatError(
                f"Unsupported file format for imported-functions analysis: {file_format}."
            )

        try:
            sample_size = sample_path.stat().st_size
        except OSError as exc:
            raise ImportedFunctionsAnalysisError(
                "Could not read the stored sample."
            ) from exc
        if sample_size > MAX_UPLOAD_SIZE:
            raise ImportedFunctionsSampleTooLargeError(
                "Stored sample exceeds the 25 MB size limit."
            )

        if file_format == "PE":
            return self._analyze_pe(sample_path)
        return self._analyze_elf(sample_path)

    def _analyze_pe(self, sample_path: Path) -> dict[str, object]:
        """Extract normal and delay-loaded PE imports with available metadata."""
        try:
            pe = pefile.PE(name=str(sample_path), fast_load=True)
            if pe.OPTIONAL_HEADER is None:
                return self._result("PE", "malformed")

            directory_names = (
                "IMAGE_DIRECTORY_ENTRY_IMPORT",
                "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
            )
            directories: list[int] = [
                int(pefile.DIRECTORY_ENTRY[name])
                for name in directory_names
                if name in pefile.DIRECTORY_ENTRY
            ]
            parser = cast(_PEDataDirectoryParser, pe)
            parser.parse_data_directories(directories=directories)

            imports: list[dict[str, object]] = []
            seen: set[tuple[str | None, str | None, int | None, str]] = set()
            results_truncated = False
            entries_scanned = 0
            import_tables = (
                ("DIRECTORY_ENTRY_IMPORT", "normal"),
                ("DIRECTORY_ENTRY_DELAY_IMPORT", "delay"),
            )
            for entry_name, table_kind in import_tables:
                for descriptor in getattr(pe, entry_name, []) or []:
                    library, library_truncated = self._decode(descriptor.dll)
                    for imported in descriptor.imports:
                        if entries_scanned >= _MAX_IMPORT_ENTRIES_SCANNED:
                            results_truncated = True
                            break
                        entries_scanned += 1
                        function_name, function_name_truncated = self._decode(
                            imported.name
                        )
                        ordinal = (
                            int(imported.ordinal)
                            if imported.ordinal is not None
                            else None
                        )
                        address_value = getattr(imported, "address", None)
                        address = (
                            int(address_value) if address_value is not None else None
                        )
                        unique_key = (
                            library,
                            function_name,
                            ordinal,
                            table_kind,
                        )
                        if unique_key in seen:
                            continue
                        if len(imports) >= _MAX_IMPORTS:
                            results_truncated = True
                            break
                        seen.add(unique_key)

                        metadata: dict[str, object] = {
                            "table": table_kind,
                            "import_address": address,
                        }
                        hint = getattr(imported, "hint", None)
                        if hint is not None:
                            metadata["hint"] = int(hint)
                        if function_name_truncated:
                            metadata["name_truncated"] = True
                            results_truncated = True
                        if library_truncated:
                            metadata["library_name_truncated"] = True
                            results_truncated = True
                        imports.append(
                            {
                                "file_format": "PE",
                                "name": function_name,
                                "library": library,
                                "ordinal": ordinal,
                                "metadata": metadata,
                            }
                        )
                        if results_truncated:
                            break
                    if results_truncated:
                        break
        except (pefile.PEFormatError, struct.error, IndexError, ValueError, OverflowError):
            logger.info("Malformed PE sample encountered during import analysis.")
            return self._result("PE", "malformed")
        except Exception as exc:
            logger.exception("Unexpected error parsing PE imports.")
            raise ImportedFunctionsAnalysisError(
                "PE import parsing failed."
            ) from exc

        # A declared table that cannot be read is missing data, not "no imports".
        missing_file_data = self._pe_import_data_missing(
            pe, directories, sample_path, bool(imports)
        )
        results_truncated = results_truncated or missing_file_data
        result = self._result(
            "PE",
            "truncated" if results_truncated else "ok" if imports else "no_imports",
            imports=imports,
            results_truncated=results_truncated,
        )
        if missing_file_data:
            result["missing_file_data"] = True
        return result

    @staticmethod
    def _pe_import_data_missing(
        pe: pefile.PE,
        directories: list[int],
        sample_path: Path,
        imports_found: bool,
    ) -> bool:
        """Report whether the header declares imports that the file does not hold."""
        file_size = sample_path.stat().st_size
        data_directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        for index in directories:
            if index >= len(data_directories):
                continue
            address = int(data_directories[index].VirtualAddress)
            if address == 0 or int(data_directories[index].Size) == 0:
                continue
            for section in pe.sections:
                start = int(section.VirtualAddress)
                raw_size = int(section.SizeOfRawData)
                span = max(raw_size, int(section.Misc_VirtualSize))
                if start <= address < start + span:
                    if int(section.PointerToRawData) + raw_size > file_size:
                        return True
                    break
            else:
                if not imports_found:
                    return True
        return False

    def _analyze_elf(self, sample_path: Path) -> dict[str, object]:
        """Extract undefined dynamic symbols and related relocation metadata."""
        try:
            with sample_path.open("rb") as sample:
                elf = ELFFile(sample)
                imports_by_index: dict[
                    tuple[int, int],
                    tuple[dict[str, object], list[dict[str, object]]],
                ] = {}
                imports: list[dict[str, object]] = []
                shared_libraries: list[str] = []
                shared_libraries_seen: set[str] = set()
                shared_libraries_truncated = False
                results_truncated = False
                dynamic_tags_scanned = 0

                for section_index, section in enumerate(elf.iter_sections()):
                    if section_index >= _MAX_ELF_SECTIONS_SCANNED:
                        results_truncated = True
                        break
                    if len(section.name) > _MAX_IMPORTED_NAME_LENGTH:
                        results_truncated = True
                        break
                    if isinstance(section, DynamicSection):
                        string_table = elf.get_section(int(section["sh_link"]))
                        if not isinstance(string_table, StringTableSection):
                            continue
                        for tag in section.iter_tags():
                            if dynamic_tags_scanned >= _MAX_DYNAMIC_TAGS_SCANNED:
                                results_truncated = True
                                break
                            dynamic_tags_scanned += 1
                            if tag.entry.d_tag == "DT_NEEDED":
                                raw_library = string_table.get_string(
                                    int(tag.entry.d_val)
                                )
                                library = raw_library[:_MAX_IMPORTED_NAME_LENGTH]
                                if library not in shared_libraries_seen and len(
                                    shared_libraries
                                ) < _MAX_SHARED_LIBRARIES:
                                    shared_libraries.append(library)
                                    shared_libraries_seen.add(library)
                                elif library not in shared_libraries_seen:
                                    results_truncated = True
                                if len(raw_library) > _MAX_IMPORTED_NAME_LENGTH:
                                    shared_libraries_truncated = True
                                    results_truncated = True
                                    break
                        if shared_libraries_truncated:
                            break
                        if dynamic_tags_scanned >= _MAX_DYNAMIC_TAGS_SCANNED:
                            break

                symbols_scanned = 0
                for section_index, section in enumerate(elf.iter_sections()):
                    if section_index >= _MAX_ELF_SECTIONS_SCANNED:
                        results_truncated = True
                        break
                    if len(section.name) > _MAX_IMPORTED_NAME_LENGTH:
                        results_truncated = True
                        break
                    if not (
                        isinstance(section, SymbolTableSection)
                        and section["sh_type"] == "SHT_DYNSYM"
                    ):
                        continue

                    for symbol_index, symbol in enumerate(section.iter_symbols()):
                        if symbols_scanned >= _MAX_DYNAMIC_SYMBOLS_SCANNED:
                            results_truncated = True
                            break
                        symbols_scanned += 1
                        if symbol["st_shndx"] not in ("SHN_UNDEF", 0):
                            continue
                        if not symbol.name:
                            continue
                        if len(imports) >= _MAX_IMPORTS:
                            results_truncated = True
                            break

                        relocations: list[dict[str, object]] = []
                        symbol_name = symbol.name
                        name_truncated = len(symbol_name) > _MAX_IMPORTED_NAME_LENGTH
                        metadata: dict[str, object] = {
                            "binding": symbol["st_info"]["bind"],
                            "type": symbol["st_info"]["type"],
                            "value": int(symbol["st_value"]),
                            "size": int(symbol["st_size"]),
                            "relocations": relocations,
                        }
                        if name_truncated:
                            metadata["name_truncated"] = True
                            results_truncated = True
                        symbol_result: dict[str, object] = {
                            "file_format": "ELF",
                            "name": symbol_name[:_MAX_IMPORTED_NAME_LENGTH],
                            "library": None,
                            "ordinal": None,
                            "metadata": metadata,
                        }
                        imports_by_index[(section_index, symbol_index)] = (
                            symbol_result,
                            relocations,
                        )
                        imports.append(symbol_result)
                        if name_truncated:
                            break
                    if results_truncated:
                        break

                if elf.num_sections() == 0:
                    # The loader uses PT_DYNAMIC, so imports exist without sections.
                    (
                        imports,
                        shared_libraries,
                        results_truncated,
                    ) = self._read_dynamic_segment(elf)

                relocation_count = 0
                for section_index, section in enumerate(elf.iter_sections()):
                    if section_index >= _MAX_ELF_SECTIONS_SCANNED:
                        results_truncated = True
                        break
                    if len(section.name) > _MAX_IMPORTED_NAME_LENGTH:
                        results_truncated = True
                        break
                    if not isinstance(section, RelocationSection):
                        continue
                    symbol_table_index = int(section["sh_link"])
                    symbol_table = elf.get_section(symbol_table_index)
                    if not isinstance(symbol_table, SymbolTableSection):
                        continue

                    for relocation in section.iter_relocations():
                        if relocation_count >= _MAX_RELOCATIONS:
                            results_truncated = True
                            break
                        relocation_count += 1
                        symbol_index = int(relocation["r_info_sym"])
                        imported_result = imports_by_index.get(
                            (symbol_table_index, symbol_index)
                        )
                        if imported_result is None:
                            continue
                        imported_result[1].append(
                            {
                                "section": section.name,
                                "offset": int(relocation["r_offset"]),
                                "type": int(relocation["r_info_type"]),
                            }
                        )
                    if results_truncated and relocation_count >= _MAX_RELOCATIONS:
                        break
        except (ELFError, struct.error, IndexError, KeyError, ValueError):
            logger.info("Malformed ELF sample encountered during import analysis.")
            return self._result("ELF", "malformed")
        except OSError as exc:
            raise ImportedFunctionsAnalysisError(
                "Could not read the stored sample."
            ) from exc
        except Exception as exc:
            logger.exception("Unexpected error parsing ELF dynamic symbols.")
            raise ImportedFunctionsAnalysisError(
                "ELF import parsing failed."
            ) from exc

        return self._result(
            "ELF",
            "truncated" if results_truncated else "ok" if imports else "no_imports",
            imports=imports,
            shared_libraries=shared_libraries,
            results_truncated=results_truncated,
            shared_libraries_truncated=shared_libraries_truncated,
        )

    @staticmethod
    def _read_dynamic_segment(
        elf: ELFFile,
    ) -> tuple[list[dict[str, object]], list[str], bool]:
        """Read needed libraries and undefined symbols without section headers."""
        imports: list[dict[str, object]] = []
        libraries: list[str] = []
        truncated = False
        for segment in elf.iter_segments():
            if not isinstance(segment, DynamicSegment):
                continue
            for index, tag in enumerate(segment.iter_tags()):
                if index >= _MAX_DYNAMIC_TAGS_SCANNED:
                    truncated = True
                    break
                if tag.entry.d_tag == "DT_NEEDED":
                    library = str(tag.needed)[:_MAX_IMPORTED_NAME_LENGTH]
                    if library in libraries:
                        continue
                    if len(libraries) >= _MAX_SHARED_LIBRARIES:
                        truncated = True
                        break
                    libraries.append(library)
            for index, symbol in enumerate(segment.iter_symbols()):
                if (
                    index >= _MAX_DYNAMIC_SYMBOLS_SCANNED
                    or len(imports) >= _MAX_IMPORTS
                ):
                    truncated = True
                    break
                if symbol["st_shndx"] not in ("SHN_UNDEF", 0) or not symbol.name:
                    continue
                imports.append(
                    {
                        "file_format": "ELF",
                        "name": str(symbol.name)[:_MAX_IMPORTED_NAME_LENGTH],
                        "library": None,
                        "ordinal": None,
                        "metadata": {
                            "binding": symbol["st_info"]["bind"],
                            "type": symbol["st_info"]["type"],
                            "value": int(symbol["st_value"]),
                            "size": int(symbol["st_size"]),
                            "relocations": [],
                        },
                    }
                )
        return imports, libraries, truncated

    @staticmethod
    def _decode(value: bytes | str | None) -> tuple[str | None, bool]:
        """Decode a name into a bounded string and report whether it was clipped."""
        if value is None:
            return None, False
        if isinstance(value, bytes):
            decoded = value[:_MAX_IMPORTED_NAME_LENGTH].decode(
                "utf-8", errors="replace"
            )
            return decoded, len(value) > _MAX_IMPORTED_NAME_LENGTH
        decoded = str(value)
        return (
            decoded[:_MAX_IMPORTED_NAME_LENGTH],
            len(decoded) > _MAX_IMPORTED_NAME_LENGTH,
        )

    @staticmethod
    def _result(
        file_format: FileFormat,
        status: str,
        imports: list[dict[str, object]] | None = None,
        shared_libraries: list[str] | None = None,
        results_truncated: bool = False,
        shared_libraries_truncated: bool = False,
    ) -> dict[str, object]:
        """Build the consistent result shape used for PE and ELF samples."""
        return {
            "file_format": file_format,
            "status": status,
            "imports": imports or [],
            "shared_libraries": shared_libraries or [],
            "results_truncated": results_truncated,
            "shared_libraries_truncated": shared_libraries_truncated,
        }
