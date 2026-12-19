"""Inspect PE hardening metadata without executing the sample."""

import logging
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol, Sequence, cast

import pefile

from app.services.upload_service import MAX_UPLOAD_SIZE
from app.security_protections.models import ProtectionIssue, ProtectionResult

logger = logging.getLogger(__name__)

_LOAD_CONFIG_DIRECTORY_INDEX = 10
_IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
_IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
_IMAGE_FILE_RELOCS_STRIPPED = 0x0001
_IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
_IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
_IMAGE_GUARD_CF_INSTRUMENTED = 0x0100
_IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT = 0x0400
_PE32_MAGIC = 0x010B
_PE32_PLUS_MAGIC = 0x020B
_IMAGE_FILE_MACHINE_I386 = 0x014C
_NON_X86_MACHINE_TYPES = {0x8664, 0x01C0, 0x01C2, 0x01C4, 0xAA64}


class _DataDirectory(Protocol):
    VirtualAddress: int
    Size: int


class _OptionalHeader(Protocol):
    DllCharacteristics: int
    Magic: int
    DATA_DIRECTORY: Sequence[_DataDirectory]


class _FileHeader(Protocol):
    Machine: int
    Characteristics: int


class _LoadConfigStructure(Protocol):
    SecurityCookie: int
    SEHandlerTable: int
    SEHandlerCount: int
    GuardFlags: int


class _LoadConfigDirectory(Protocol):
    struct: _LoadConfigStructure


class _PEImage(Protocol):
    OPTIONAL_HEADER: _OptionalHeader | None
    FILE_HEADER: _FileHeader
    sections: Sequence[object]

    def parse_data_directories(self, directories: list[int]) -> None: ...


@dataclass(frozen=True)
class _LoadConfigState:
    directory_present: bool
    fields: dict[str, int]
    error_code: str | None


class PEProtectionAnalyzer:
    """Evaluate PE DLL-characteristic and load-configuration indicators."""

    def analyze(
        self, sample_path: Path
    ) -> tuple[list[ProtectionResult], list[ProtectionIssue]]:
        """Return independent PE protection results and safe parser issues."""
        try:
            sample_size = sample_path.stat().st_size
            if sample_size > MAX_UPLOAD_SIZE:
                return self._unavailable_results(
                    "sample_too_large",
                    "Sample exceeds the supported analysis size.",
                )
            pe = cast(_PEImage, pefile.PE(name=str(sample_path), fast_load=True))
            optional_header = pe.OPTIONAL_HEADER
            if optional_header is None:
                return self._unavailable_results(
                    "malformed_pe",
                    "PE optional-header metadata could not be read.",
                )
        except (OSError, pefile.PEFormatError, struct.error, IndexError, ValueError, OverflowError):
            logger.info("Malformed or unreadable PE sample in protection analysis.")
            return self._unavailable_results(
                "malformed_pe",
                "PE protection metadata could not be parsed.",
            )
        except Exception:
            logger.exception("Unexpected PE header parsing failure.")
            return self._unavailable_results(
                "parser_failure",
                "PE protection metadata could not be parsed.",
            )

        characteristics = int(optional_header.DllCharacteristics)
        load_config = self._read_load_config(pe, optional_header)
        issues: list[ProtectionIssue] = []
        if load_config.error_code is not None:
            issues.append(
                ProtectionIssue(
                    code=load_config.error_code,
                    message="Some PE load-configuration protections could not be determined.",
                )
            )

        checks: tuple[tuple[str, Callable[[], ProtectionResult]], ...] = (
            (
                "aslr",
                lambda: self._aslr_result(
                    characteristics, int(pe.FILE_HEADER.Characteristics)
                ),
            ),
            (
                "dep_nx",
                lambda: self._bit_result(
                    "dep_nx",
                    bool(characteristics & _IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
                    "IMAGE_DLLCHARACTERISTICS_NX_COMPAT",
                    "The image declares compatibility with non-executable data pages.",
                    "This image flag is not a guarantee of runtime DEP policy or memory "
                    "permissions in every process.",
                ),
            ),
            ("cfg", lambda: self._cfg_result(characteristics, load_config)),
            (
                "safeseh",
                lambda: self._safeseh_result(
                    int(pe.FILE_HEADER.Machine),
                    int(optional_header.Magic),
                    load_config,
                ),
            ),
            ("stack_cookies", lambda: self._cookie_result(load_config)),
            (
                "high_entropy_va",
                lambda: self._high_entropy_result(
                    int(optional_header.Magic), characteristics
                ),
            ),
            ("cet_compatibility", self._cet_result),
        )
        results: list[ProtectionResult] = []
        for name, check in checks:
            try:
                results.append(check())
            except Exception:
                logger.exception("PE protection check %s failed.", name)
                results.append(
                    self._unknown_result(name, "protection_check_failed")
                )
                issues.append(
                    ProtectionIssue(
                        code="protection_check_failed",
                        message=f"The {name} protection check could not be completed.",
                    )
                )
        return results, issues

    @staticmethod
    def _read_load_config(
        pe: _PEImage, optional_header: _OptionalHeader
    ) -> _LoadConfigState:
        try:
            directories = optional_header.DATA_DIRECTORY
            if len(directories) <= _LOAD_CONFIG_DIRECTORY_INDEX:
                return _LoadConfigState(False, {}, None)
            directory = directories[_LOAD_CONFIG_DIRECTORY_INDEX]
            rva = int(directory.VirtualAddress)
            size = int(directory.Size)
            if rva == 0 and size == 0:
                return _LoadConfigState(False, {}, None)
            if rva == 0 or size == 0:
                return _LoadConfigState(
                    True, {}, error_code="load_config_unavailable"
                )
            pe.parse_data_directories(directories=[_LOAD_CONFIG_DIRECTORY_INDEX])
            load_config = cast(
                _LoadConfigDirectory | None,
                getattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG", None),
            )
            if load_config is None:
                return _LoadConfigState(
                    True, {}, error_code="load_config_unavailable"
                )
            structure = load_config.struct
            fields: dict[str, int] = {}
            for name in ("SecurityCookie", "SEHandlerTable", "SEHandlerCount", "GuardFlags"):
                if hasattr(structure, name):
                    fields[name] = int(getattr(structure, name))
            return _LoadConfigState(True, fields, None)
        except (pefile.PEFormatError, struct.error, IndexError, KeyError, ValueError, OverflowError):
            logger.info("PE load-configuration directory could not be parsed.")
            return _LoadConfigState(
                True, {}, error_code="load_config_unavailable"
            )
        except Exception:
            logger.exception("Unexpected PE load-configuration parsing failure.")
            return _LoadConfigState(
                True, {}, error_code="load_config_unavailable"
            )

    @staticmethod
    def _bit_result(
        name: str,
        enabled: bool,
        field_name: str,
        explanation: str,
        limitation: str,
    ) -> ProtectionResult:
        status = "enabled" if enabled else "disabled"
        value = "set" if enabled else "not set"
        return ProtectionResult(
            name=name,
            file_format="PE",
            status=status,
            evidence=[f"{field_name} is {value} in DllCharacteristics."],
            explanation=explanation,
            security_significance=(
                "This is a defense-in-depth hardening feature when supported by the "
                "operating system and loader."
            ),
            limitations=[limitation],
        )

    @staticmethod
    def _aslr_result(
        characteristics: int, file_characteristics: int
    ) -> ProtectionResult:
        dynamic_base = bool(characteristics & _IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)
        result = PEProtectionAnalyzer._bit_result(
            "aslr",
            dynamic_base,
            "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE",
            "ASLR allows a compatible image to be relocated by the loader.",
            "The flag indicates image relocation support; it does not guarantee "
            "that every process or operating-system configuration randomizes it.",
        )
        if not dynamic_base or not file_characteristics & _IMAGE_FILE_RELOCS_STRIPPED:
            return result
        # The image asks for ASLR but lacks the data needed to load elsewhere.
        return result.model_copy(
            update={
                "status": "disabled",
                "evidence": [
                    *result.evidence,
                    "IMAGE_FILE_RELOCS_STRIPPED is set in the file characteristics.",
                ],
                "explanation": (
                    "The ASLR flag is set, but relocation data was removed, so the "
                    "loader cannot move the image to a random address."
                ),
            }
        )

    @staticmethod
    def _cfg_result(
        characteristics: int, state: _LoadConfigState
    ) -> ProtectionResult:
        header_flag = bool(
            characteristics & _IMAGE_DLLCHARACTERISTICS_GUARD_CF
        )
        guard_flags = state.fields.get("GuardFlags")
        if guard_flags is None:
            if not state.directory_present and not header_flag:
                status = "not_present"
                evidence = ["No load-configuration directory or Guard CF image flag."]
                error_code = None
            elif header_flag:
                status = "partial"
                evidence = ["IMAGE_DLLCHARACTERISTICS_GUARD_CF is set."]
                error_code = state.error_code
            else:
                status = "unknown"
                evidence = []
                error_code = state.error_code or "guard_flags_unavailable"
            explanation = (
                "Control Flow Guard requires consistent image and load-configuration "
                "metadata."
            )
            limitations = [
                "The image flag alone does not establish that the Guard CF function "
                "table and instrumentation metadata are complete."
            ]
        else:
            instrumented = bool(guard_flags & _IMAGE_GUARD_CF_INSTRUMENTED)
            function_table = bool(
                guard_flags & _IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT
            )
            if header_flag and instrumented and function_table:
                status = "enabled"
                error_code = None
            elif header_flag or instrumented or function_table:
                status = "partial"
                error_code = None
            else:
                status = "disabled"
                error_code = None
            evidence = [
                f"IMAGE_DLLCHARACTERISTICS_GUARD_CF is {'set' if header_flag else 'not set'}.",
                f"LoadConfig.GuardFlags=0x{guard_flags:08x}.",
            ]
            explanation = (
                "CFG status is based on the image Guard CF flag and load-config "
                "instrumentation and function-table flags."
            )
            limitations = [
                "Metadata indicates image-level CFG support; it does not prove that "
                "every indirect call or runtime path is protected."
            ]
        return ProtectionResult(
            name="cfg",
            file_format="PE",
            status=status,
            evidence=evidence,
            explanation=explanation,
            security_significance=(
                "CFG can constrain indirect control-flow transfers when the operating "
                "system and process policy honor the metadata."
            ),
            limitations=limitations,
            error_code=error_code,
        )

    @staticmethod
    def _safeseh_result(
        machine: int, magic: int, state: _LoadConfigState
    ) -> ProtectionResult:
        if machine != _IMAGE_FILE_MACHINE_I386:
            status = (
                "not_applicable"
                if machine in _NON_X86_MACHINE_TYPES
                else "unknown"
            )
            return ProtectionResult(
                name="safeseh",
                file_format="PE",
                status=status,
                evidence=[f"Machine=0x{machine:04x}; optional-header magic=0x{magic:04x}."],
                explanation=(
                    "SafeSEH metadata applies to 32-bit x86 PE images."
                    if status == "not_applicable"
                    else "The PE machine type is not recognized for SafeSEH applicability."
                ),
                security_significance=(
                    "SafeSEH can restrict valid structured exception handlers on "
                    "supported 32-bit Windows systems."
                ),
                limitations=(
                    ["SafeSEH is not applicable to this PE architecture."]
                    if status == "not_applicable"
                    else ["Unknown machine metadata prevents determining applicability."]
                ),
                error_code=(
                    None if status == "not_applicable" else "machine_type_unknown"
                ),
            )
        if magic != _PE32_MAGIC:
            return ProtectionResult(
                name="safeseh",
                file_format="PE",
                status="unknown",
                evidence=[f"Machine=0x{machine:04x}; optional-header magic=0x{magic:04x}."],
                explanation="The x86 machine type and optional-header format are inconsistent.",
                security_significance=(
                    "SafeSEH can restrict valid structured exception handlers on "
                    "supported 32-bit Windows systems."
                ),
                limitations=["Malformed architecture metadata prevents SafeSEH assessment."],
                error_code="machine_type_mismatch",
            )

        table = state.fields.get("SEHandlerTable")
        count = state.fields.get("SEHandlerCount")
        if table is None or count is None:
            status = "not_present" if not state.directory_present else "unknown"
            error_code = (
                None
                if status == "not_present"
                else state.error_code or "safeseh_metadata_unavailable"
            )
            evidence = (
                ["No SafeSEH load-configuration metadata is present."]
                if status == "not_present"
                else []
            )
        elif table > 0 and count > 0:
            status = "enabled"
            error_code = None
            evidence = [
                f"SEHandlerTable=0x{table:x}.",
                f"SEHandlerCount={count}.",
            ]
        elif table == 0 and count == 0:
            status = "not_present"
            error_code = None
            evidence = ["SEHandlerTable and SEHandlerCount are both zero."]
        else:
            status = "unknown"
            error_code = "safeseh_metadata_inconsistent"
            evidence = [f"SEHandlerTable=0x{table:x}; SEHandlerCount={count}."]
        return ProtectionResult(
            name="safeseh",
            file_format="PE",
            status=status,
            evidence=evidence,
            explanation=(
                "SafeSEH is determined from the x86 load-configuration handler table."
            ),
            security_significance=(
                "A SafeSEH table can restrict valid exception handlers in 32-bit "
                "Windows images."
            ),
            limitations=[
                "A present table indicates image metadata, not protection of unrelated "
                "exception-dispatch mechanisms."
            ],
            error_code=error_code,
        )

    @staticmethod
    def _cookie_result(state: _LoadConfigState) -> ProtectionResult:
        cookie = state.fields.get("SecurityCookie")
        if cookie is None:
            status = "not_present" if not state.directory_present else "unknown"
            evidence = (
                ["No security-cookie field is present in the load configuration."]
                if status == "not_present"
                else []
            )
            error_code = (
                None
                if status == "not_present"
                else state.error_code or "security_cookie_unavailable"
            )
        elif cookie:
            status = "partial"
            evidence = [f"LoadConfig.SecurityCookie=0x{cookie:x}."]
            error_code = None
        else:
            status = "not_present"
            evidence = ["LoadConfig.SecurityCookie is zero."]
            error_code = None
        return ProtectionResult(
            name="stack_cookies",
            file_format="PE",
            status=status,
            evidence=evidence,
            explanation=(
                "A non-zero load-config security-cookie pointer is a binary-level "
                "stack-protection indicator."
            ),
            security_significance=(
                "Stack cookies can detect some stack-buffer overwrites before a "
                "function returns."
            ),
            limitations=[
                "The metadata does not prove that every function uses a cookie or that "
                "all stack corruption is detected."
            ],
            error_code=error_code,
        )

    @staticmethod
    def _high_entropy_result(
        magic: int, characteristics: int
    ) -> ProtectionResult:
        if magic != _PE32_PLUS_MAGIC:
            return ProtectionResult(
                name="high_entropy_va",
                file_format="PE",
                status="not_applicable",
                evidence=[f"Optional-header magic=0x{magic:04x}."],
                explanation="High Entropy VA is applicable to 64-bit PE images.",
                security_significance=(
                    "High Entropy VA can increase the address-space randomization "
                    "range on supported Windows systems."
                ),
                limitations=["This image is not PE32+."],
            )
        return PEProtectionAnalyzer._bit_result(
            "high_entropy_va",
            bool(characteristics & _IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
            "IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA",
            "The PE32+ image declares whether high-entropy virtual-address "
            "randomization is supported.",
            "The flag does not guarantee that the loader or process policy uses the "
            "full address-space range.",
        )

    @staticmethod
    def _cet_result() -> ProtectionResult:
        return ProtectionResult(
            name="cet_compatibility",
            file_format="PE",
            status="unknown",
            explanation=(
                "The installed pefile parser does not expose a reliable extended "
                "CET-compatibility field for this image."
            ),
            security_significance=(
                "CET compatibility metadata can inform hardware-assisted control-flow "
                "and shadow-stack enforcement."
            ),
            limitations=[
                "CET compatibility is not inferred from unrelated Guard CF flags."
            ],
            error_code="metadata_unavailable",
        )

    @staticmethod
    def _unavailable_results(
        error_code: str, message: str
    ) -> tuple[list[ProtectionResult], list[ProtectionIssue]]:
        names = (
            "aslr",
            "dep_nx",
            "cfg",
            "safeseh",
            "stack_cookies",
            "high_entropy_va",
            "cet_compatibility",
        )
        results = [
            ProtectionResult(
                name=name,
                file_format="PE",
                status="unknown",
                explanation="Required PE metadata could not be read.",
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
            file_format="PE",
            status="unknown",
            explanation="This protection check could not be completed.",
            security_significance="This protection could not be assessed.",
            limitations=["No conclusion about whether the protection is enabled."],
            error_code=error_code,
        )
