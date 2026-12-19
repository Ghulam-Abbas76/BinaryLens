"""Inspect ELF program-header, dynamic, and symbol hardening indicators."""

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection, DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import StringTableSection, SymbolTableSection

from app.security_protections.models import ProtectionIssue, ProtectionResult
from app.services.upload_service import MAX_UPLOAD_SIZE

logger = logging.getLogger(__name__)

_MAX_ELF_SECTIONS = 4_096
_MAX_ELF_SEGMENTS = 1_024
_MAX_DYNAMIC_TAGS = 50_000
_MAX_SYMBOLS = 100_000
_MAX_PATH_ENTRIES = 32
_MAX_PATH_STRING_LENGTH = 512
_PF_X = 0x1
_PF_W = 0x2
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_ET_EXEC = "ET_EXEC"
_ET_DYN = "ET_DYN"
_ET_REL = "ET_REL"


@dataclass
class _SegmentFacts:
    stack_flags: list[int]
    has_relro: bool
    load_flags: list[int]
    has_interpreter: bool
    complete: bool
    error_code: str | None


@dataclass
class _DynamicFacts:
    bind_now: bool
    rpaths: list[str]
    runpaths: list[str]
    complete: bool
    error_code: str | None


@dataclass
class _SymbolFacts:
    tables_found: bool
    canary_names: list[str]
    complete: bool
    error_code: str | None


class ELFProtectionAnalyzer:
    """Evaluate ELF hardening indicators with bounded metadata scans."""

    def analyze(
        self, sample_path: Path
    ) -> tuple[list[ProtectionResult], list[ProtectionIssue]]:
        """Return independent ELF protection results and safe parser issues."""
        try:
            sample_size = sample_path.stat().st_size
            if sample_size > MAX_UPLOAD_SIZE:
                return self._unavailable_results(
                    "sample_too_large",
                    "Sample exceeds the supported analysis size.",
                )
            with sample_path.open("rb") as sample:
                elf = ELFFile(sample)
                file_type = str(elf.header["e_type"])
                entrypoint = int(elf.header["e_entry"])
                try:
                    segments = self._inspect_segments(elf)
                except Exception:
                    logger.exception("ELF program-header checks failed.")
                    segments = _SegmentFacts(
                        stack_flags=[],
                        has_relro=False,
                        load_flags=[],
                        has_interpreter=False,
                        complete=False,
                        error_code="segment_metadata_unavailable",
                    )
                try:
                    dynamic = self._inspect_dynamic(elf)
                except Exception:
                    logger.exception("ELF dynamic checks failed.")
                    dynamic = _DynamicFacts(
                        bind_now=False,
                        rpaths=[],
                        runpaths=[],
                        complete=False,
                        error_code="dynamic_metadata_unavailable",
                    )
                try:
                    symbols = self._inspect_symbols(elf)
                except Exception:
                    logger.exception("ELF symbol checks failed.")
                    symbols = _SymbolFacts(
                        tables_found=False,
                        canary_names=[],
                        complete=False,
                        error_code="symbol_metadata_unavailable",
                    )
        except (OSError, ELFError, KeyError, IndexError, ValueError, OverflowError):
            logger.info("Malformed or unreadable ELF sample in protection analysis.")
            return self._unavailable_results(
                "malformed_elf",
                "ELF protection metadata could not be parsed.",
            )
        except Exception:
            logger.exception("Unexpected ELF header parsing failure.")
            return self._unavailable_results(
                "parser_failure",
                "ELF protection metadata could not be parsed.",
            )

        issues: list[ProtectionIssue] = []
        for error_code, message in (
            (
                segments.error_code,
                "Some ELF program-header protections could not be determined.",
            ),
            (
                dynamic.error_code,
                "Some ELF dynamic-linker protections could not be determined.",
            ),
            (
                symbols.error_code,
                "ELF stack-canary symbols could not be fully inspected.",
            ),
        ):
            if error_code is not None:
                issues.append(ProtectionIssue(code=error_code, message=message))

        checks: tuple[tuple[str, Callable[[], ProtectionResult]], ...] = (
            ("pie", lambda: self._pie_result(file_type, entrypoint, segments)),
            ("nx_stack", lambda: self._nx_result(segments)),
            ("relro", lambda: self._relro_result(segments, dynamic)),
            ("stack_canaries", lambda: self._canary_result(symbols)),
            ("rpath", lambda: self._path_result("rpath", dynamic.rpaths, dynamic)),
            ("runpath", lambda: self._path_result("runpath", dynamic.runpaths, dynamic)),
            ("w_x_segments", lambda: self._wx_result(segments)),
        )
        results: list[ProtectionResult] = []
        for name, check in checks:
            try:
                results.append(check())
            except Exception:
                logger.exception("ELF protection check %s failed.", name)
                results.append(self._unknown_result(name, "protection_check_failed"))
                issues.append(
                    ProtectionIssue(
                        code="protection_check_failed",
                        message=f"The {name} protection check could not be completed.",
                    )
                )
        return results, issues

    @staticmethod
    def _inspect_segments(elf: ELFFile) -> _SegmentFacts:
        facts = _SegmentFacts([], False, [], False, True, None)
        try:
            for index, segment in enumerate(elf.iter_segments()):
                if index >= _MAX_ELF_SEGMENTS:
                    facts.complete = False
                    facts.error_code = "segment_scan_truncated"
                    break
                segment_type = str(segment["p_type"])
                flags = int(segment["p_flags"])
                if segment_type == "PT_GNU_STACK":
                    facts.stack_flags.append(flags)
                elif segment_type == "PT_GNU_RELRO":
                    facts.has_relro = True
                elif segment_type == "PT_LOAD":
                    facts.load_flags.append(flags)
                elif segment_type == "PT_INTERP":
                    facts.has_interpreter = True
        except (ELFError, KeyError, IndexError, ValueError, OverflowError):
            facts.complete = False
            facts.error_code = "segment_metadata_unavailable"
            logger.info("ELF program headers could not be fully inspected.")
        except Exception:
            facts.complete = False
            facts.error_code = "segment_metadata_unavailable"
            logger.exception("Unexpected ELF program-header inspection failure.")
        return facts

    @staticmethod
    def _inspect_dynamic(elf: ELFFile) -> _DynamicFacts:
        facts = _DynamicFacts(False, [], [], True, None)
        tags_scanned = 0
        sections_scanned = 0
        dynamic_section_found = False
        try:
            for section in elf.iter_sections():
                if sections_scanned >= _MAX_ELF_SECTIONS:
                    facts.complete = False
                    facts.error_code = "dynamic_scan_truncated"
                    break
                sections_scanned += 1
                if not isinstance(section, DynamicSection):
                    continue
                dynamic_section_found = True
                string_table = elf.get_section(int(section["sh_link"]))
                if not isinstance(string_table, StringTableSection):
                    facts.complete = False
                    facts.error_code = "dynamic_string_table_unavailable"
                    continue
                for tag in section.iter_tags():
                    if tags_scanned >= _MAX_DYNAMIC_TAGS:
                        facts.complete = False
                        facts.error_code = "dynamic_scan_truncated"
                        return facts
                    tags_scanned += 1
                    tag_name = str(tag.entry.d_tag)
                    value = int(tag.entry.d_val)
                    ELFProtectionAnalyzer._record_dynamic_tag(
                        facts,
                        tag_name,
                        value,
                        string_table.get_string(value)
                        if tag_name in ("DT_RPATH", "DT_RUNPATH")
                        else None,
                    )
            if not dynamic_section_found:
                # The loader reads PT_DYNAMIC; section headers may be removed.
                for segment in elf.iter_segments():
                    if not isinstance(segment, DynamicSegment):
                        continue
                    for tag in segment.iter_tags():
                        if tags_scanned >= _MAX_DYNAMIC_TAGS:
                            facts.complete = False
                            facts.error_code = "dynamic_scan_truncated"
                            return facts
                        tags_scanned += 1
                        tag_name = str(tag.entry.d_tag)
                        path_value = (
                            str(tag.rpath)
                            if tag_name == "DT_RPATH"
                            else str(tag.runpath)
                            if tag_name == "DT_RUNPATH"
                            else None
                        )
                        ELFProtectionAnalyzer._record_dynamic_tag(
                            facts, tag_name, int(tag.entry.d_val), path_value
                        )
        except (ELFError, KeyError, IndexError, ValueError, OverflowError):
            facts.complete = False
            facts.error_code = "dynamic_metadata_unavailable"
            logger.info("ELF dynamic metadata could not be fully inspected.")
        except Exception:
            facts.complete = False
            facts.error_code = "dynamic_metadata_unavailable"
            logger.exception("Unexpected ELF dynamic-metadata inspection failure.")
        return facts

    @staticmethod
    def _record_dynamic_tag(
        facts: _DynamicFacts, tag_name: str, value: int, path_value: str | None
    ) -> None:
        """Store one dynamic entry that affects binding or library search paths."""
        if tag_name == "DT_BIND_NOW":
            facts.bind_now = True
        elif tag_name == "DT_FLAGS" and value & _DF_BIND_NOW:
            facts.bind_now = True
        elif tag_name == "DT_FLAGS_1" and value & _DF_1_NOW:
            facts.bind_now = True
        elif path_value is not None:
            target = facts.rpaths if tag_name == "DT_RPATH" else facts.runpaths
            if len(target) < _MAX_PATH_ENTRIES:
                target.append(path_value[:_MAX_PATH_STRING_LENGTH])
            else:
                facts.complete = False
                facts.error_code = "dynamic_entries_truncated"
            if len(path_value) > _MAX_PATH_STRING_LENGTH:
                facts.complete = False
                facts.error_code = "dynamic_string_truncated"

    @staticmethod
    def _inspect_symbols(elf: ELFFile) -> _SymbolFacts:
        facts = _SymbolFacts(False, [], True, None)
        symbols_scanned = 0
        sections_scanned = 0
        try:
            for section in elf.iter_sections():
                if sections_scanned >= _MAX_ELF_SECTIONS:
                    facts.complete = False
                    facts.error_code = "symbol_scan_truncated"
                    break
                sections_scanned += 1
                if not (
                    isinstance(section, SymbolTableSection)
                    and section["sh_type"] in ("SHT_DYNSYM", "SHT_SYMTAB")
                ):
                    continue
                facts.tables_found = True
                for symbol in section.iter_symbols():
                    if symbols_scanned >= _MAX_SYMBOLS:
                        facts.complete = False
                        facts.error_code = "symbol_scan_truncated"
                        return facts
                    symbols_scanned += 1
                    name = str(symbol.name)
                    if name in ("__stack_chk_fail", "__stack_chk_guard"):
                        if name not in facts.canary_names:
                            facts.canary_names.append(name)
            if not facts.tables_found:
                for segment in elf.iter_segments():
                    if not isinstance(segment, DynamicSegment):
                        continue
                    for symbol in segment.iter_symbols():
                        facts.tables_found = True
                        if symbols_scanned >= _MAX_SYMBOLS:
                            facts.complete = False
                            facts.error_code = "symbol_scan_truncated"
                            return facts
                        symbols_scanned += 1
                        name = str(symbol.name)
                        if (
                            name in ("__stack_chk_fail", "__stack_chk_guard")
                            and name not in facts.canary_names
                        ):
                            facts.canary_names.append(name)
        except (ELFError, KeyError, IndexError, ValueError, OverflowError):
            facts.complete = False
            facts.error_code = "symbol_metadata_unavailable"
            logger.info("ELF symbol tables could not be fully inspected.")
        except Exception:
            facts.complete = False
            facts.error_code = "symbol_metadata_unavailable"
            logger.exception("Unexpected ELF symbol-table inspection failure.")
        return facts

    @staticmethod
    def _pie_result(
        file_type: str, entrypoint: int, segments: _SegmentFacts
    ) -> ProtectionResult:
        evidence = [f"ELF e_type={file_type}.", f"ELF entry point=0x{entrypoint:x}."]
        limitations: list[str] = []
        if file_type == _ET_EXEC:
            status = "disabled"
            explanation = "ET_EXEC identifies a fixed-address executable, not a PIE image."
        elif file_type == _ET_DYN and segments.has_interpreter:
            status = "enabled"
            evidence.append("A PT_INTERP program header is present.")
            explanation = "ET_DYN with an interpreter is consistent with a PIE executable."
            limitations.append(
                "The classification uses ELF type and interpreter metadata; runtime "
                "loader behavior is not executed or verified."
            )
        elif file_type == _ET_DYN and not segments.complete:
            status = "unknown"
            explanation = "ET_DYN may describe a PIE or shared object."
            limitations.append("Program headers could not be completely inspected.")
        elif file_type == _ET_DYN and entrypoint == 0:
            status = "not_applicable"
            explanation = "ET_DYN without an entry point is consistent with a shared library."
            limitations.append(
                "ELF metadata cannot conclusively distinguish every shared object "
                "from unusual executable layouts."
            )
        elif file_type == _ET_DYN:
            status = "unknown"
            explanation = "ET_DYN may describe a static PIE or a shared object."
            limitations.append(
                "No PT_INTERP header was found to distinguish a PIE executable from "
                "a shared object."
            )
        elif file_type == _ET_REL:
            status = "not_applicable"
            explanation = "Relocatable object files are not loadable PIE executables."
        else:
            status = "not_applicable"
            explanation = "PIE classification applies to executable ELF images."
        return ProtectionResult(
            name="pie",
            file_format="ELF",
            status=status,
            evidence=evidence,
            explanation=explanation,
            security_significance=(
                "PIE enables an executable image to be relocated, supporting ASLR "
                "when the operating system and loader apply it."
            ),
            limitations=limitations,
            error_code=(
                segments.error_code
                if status == "unknown" and not segments.complete
                else None
            ),
        )

    @staticmethod
    def _nx_result(segments: _SegmentFacts) -> ProtectionResult:
        if segments.stack_flags:
            executable = any(flags & _PF_X for flags in segments.stack_flags)
            status = "disabled" if executable else "enabled"
            evidence = [
                f"PT_GNU_STACK p_flags=0x{flags:x}."
                for flags in segments.stack_flags
            ]
            explanation = (
                "An executable GNU_STACK requests an executable process stack."
                if executable
                else "GNU_STACK is present without execute permission."
            )
            error_code = None
        elif not segments.complete:
            status = "unknown"
            evidence = []
            explanation = "GNU_STACK metadata could not be fully inspected."
            error_code = segments.error_code
        else:
            status = "not_present"
            evidence = ["No PT_GNU_STACK program header is present."]
            explanation = (
                "The file does not explicitly declare GNU_STACK permissions; "
                "the effective default is platform-dependent."
            )
            error_code = None
        return ProtectionResult(
            name="nx_stack",
            file_format="ELF",
            status=status,
            evidence=evidence,
            explanation=explanation,
            security_significance=(
                "A non-executable stack reduces the ability to execute injected "
                "instructions from stack memory."
            ),
            limitations=[
                "Program-header metadata does not verify effective runtime memory "
                "permissions or platform policy."
            ],
            error_code=error_code,
        )

    @staticmethod
    def _relro_result(
        segments: _SegmentFacts, dynamic: _DynamicFacts
    ) -> ProtectionResult:
        if not segments.has_relro:
            status = "not_present" if segments.complete else "unknown"
            evidence = (
                ["No PT_GNU_RELRO program header is present."]
                if segments.complete
                else []
            )
            explanation = (
                "No GNU_RELRO region is declared."
                if segments.complete
                else "GNU_RELRO metadata could not be fully inspected."
            )
            error_code = None if segments.complete else segments.error_code
        elif not dynamic.complete and not dynamic.bind_now:
            status = "partial"
            evidence = ["PT_GNU_RELRO program header is present."]
            explanation = "GNU_RELRO is present, but full-RELRO binding metadata is unavailable."
            error_code = dynamic.error_code
        elif dynamic.bind_now:
            status = "enabled"
            evidence = [
                "PT_GNU_RELRO program header is present.",
                "NOW binding metadata is present (DT_BIND_NOW, DF_BIND_NOW, or DF_1_NOW).",
            ]
            explanation = "GNU_RELRO and immediate binding metadata indicate full RELRO."
            error_code = None
        else:
            status = "partial"
            evidence = [
                "PT_GNU_RELRO program header is present.",
                "No immediate-binding metadata was found.",
            ]
            explanation = "GNU_RELRO is present without immediate binding (partial RELRO)."
            error_code = None
        return ProtectionResult(
            name="relro",
            file_format="ELF",
            status=status,
            evidence=evidence,
            explanation=explanation,
            security_significance=(
                "RELRO can make selected relocation-related memory read-only after "
                "loading; immediate binding is needed for full RELRO."
            ),
            limitations=[
                "Classification uses program headers and dynamic tags; it does not "
                "verify runtime loader behavior."
            ],
            error_code=error_code,
        )

    @staticmethod
    def _canary_result(symbols: _SymbolFacts) -> ProtectionResult:
        if symbols.canary_names:
            status = "partial"
            evidence = [
                f"Symbol-table indicator present: {name}."
                for name in symbols.canary_names
            ]
            explanation = (
                "Stack-protector runtime symbols are present as binary-level indicators."
            )
            error_code = symbols.error_code if not symbols.complete else None
        elif not symbols.tables_found or not symbols.complete:
            status = "unknown"
            evidence = (
                ["No symbol table was available."]
                if not symbols.tables_found
                else []
            )
            explanation = "Available symbol metadata cannot establish canary usage."
            error_code = symbols.error_code
        else:
            status = "not_present"
            evidence = [
                "No __stack_chk_fail or __stack_chk_guard symbol was found."
            ]
            explanation = (
                "The inspected symbol tables do not contain common stack-canary indicators."
            )
            error_code = None
        return ProtectionResult(
            name="stack_canaries",
            file_format="ELF",
            status=status,
            evidence=evidence,
            explanation=explanation,
            security_significance=(
                "Stack canaries can detect some stack-buffer overwrites before a "
                "function returns."
            ),
            limitations=[
                "Symbol presence does not prove that every function is protected; "
                "symbols may be stripped, renamed, or unused."
            ],
            error_code=error_code,
        )

    @staticmethod
    def _path_result(
        name: str, paths: list[str], dynamic: _DynamicFacts
    ) -> ProtectionResult:
        if paths:
            status = "enabled"
            evidence = [
                f"{'DT_RPATH' if name == 'rpath' else 'DT_RUNPATH'}={value}"
                for value in paths
            ]
            explanation = f"{name.upper()} entries are present in dynamic metadata."
            error_code = dynamic.error_code if not dynamic.complete else None
        elif not dynamic.complete:
            status = "unknown"
            evidence = []
            explanation = f"{name.upper()} metadata could not be fully inspected."
            error_code = dynamic.error_code
        else:
            status = "not_present"
            evidence = [f"No {name.upper()} entry was found in dynamic metadata."]
            explanation = f"No {name.upper()} search path is declared in the inspected metadata."
            error_code = None
        return ProtectionResult(
            name=name,
            file_format="ELF",
            status=status,
            evidence=evidence,
            explanation=explanation,
            security_significance=(
                "Embedded runtime search paths can affect shared-library resolution "
                "depending on loader policy and the path contents."
            ),
            limitations=[
                "Presence alone does not establish an unsafe path or vulnerable "
                "library resolution."
            ],
            error_code=error_code,
        )

    @staticmethod
    def _wx_result(segments: _SegmentFacts) -> ProtectionResult:
        writable_executable = [
            flags
            for flags in segments.load_flags
            if flags & _PF_W and flags & _PF_X
        ]
        if writable_executable:
            status = "disabled"
            evidence = [
                f"PT_LOAD p_flags=0x{flags:x} has both PF_W and PF_X."
                for flags in writable_executable
            ]
            explanation = "At least one load segment is marked both writable and executable."
            error_code = None
        elif not segments.load_flags:
            status = "not_applicable" if segments.complete else "unknown"
            evidence = []
            explanation = (
                "No PT_LOAD segments are available for a W^X observation."
                if segments.complete
                else "Load-segment permissions could not be fully inspected."
            )
            error_code = None if segments.complete else segments.error_code
        elif not segments.complete:
            status = "unknown"
            evidence = []
            explanation = "Load-segment permissions could not be fully inspected."
            error_code = segments.error_code
        else:
            status = "enabled"
            evidence = [
                f"Inspected {len(segments.load_flags)} PT_LOAD segment(s); none is both writable and executable."
            ]
            explanation = "No inspected load segment is simultaneously writable and executable."
            error_code = None
        return ProtectionResult(
            name="w_x_segments",
            file_format="ELF",
            status=status,
            evidence=evidence,
            explanation=explanation,
            security_significance=(
                "Separating writable and executable load segments can reduce the "
                "risk of executing modified data."
            ),
            limitations=[
                "This is a static observation of PT_LOAD flags, not proof of runtime "
                "memory permissions or a process-wide W^X policy."
            ],
            error_code=error_code,
        )

    @staticmethod
    def _unavailable_results(
        error_code: str, message: str
    ) -> tuple[list[ProtectionResult], list[ProtectionIssue]]:
        names = (
            "pie",
            "nx_stack",
            "relro",
            "stack_canaries",
            "rpath",
            "runpath",
            "w_x_segments",
        )
        results = [
            ProtectionResult(
                name=name,
                file_format="ELF",
                status="unknown",
                explanation="Required ELF metadata could not be read.",
                security_significance="This protection could not be assessed.",
                limitations=["No conclusion about whether the protection is enabled."],
                error_code=error_code,
            )
            for name in names
        ]
        return results, [ProtectionIssue(code=error_code, message=message)]

    @staticmethod
    def _unknown_result(name: str, error_code: str) -> ProtectionResult:
        return ProtectionResult(
            name=name,
            file_format="ELF",
            status="unknown",
            explanation="This protection check could not be completed.",
            security_significance="This protection could not be assessed.",
            limitations=["No conclusion about whether the protection is enabled."],
            error_code=error_code,
        )
