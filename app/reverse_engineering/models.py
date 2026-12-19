"""Structured response models for reverse-engineering results."""

from typing import Literal

from pydantic import BaseModel, Field

AnalysisStatus = Literal[
    "completed", "partial", "unavailable", "failed", "unsupported", "empty"
]


def _new_disassembly_sections() -> list["DisassemblySection"]:
    return []


def _new_instructions() -> list["Instruction"]:
    return []


def _new_function_records() -> list["FunctionRecord"]:
    return []


def _new_code_regions() -> list["HeuristicCodeRegion"]:
    return []


def _new_decompiled_functions() -> list["DecompiledFunction"]:
    return []


def _new_analysis_messages() -> list["AnalysisMessage"]:
    return []


class AnalysisMessage(BaseModel):
    """A safe, user-facing warning or error."""

    code: str
    message: str


class Instruction(BaseModel):
    """One decoded machine instruction."""

    address: int
    mnemonic: str
    operands: str
    bytes: str = Field(description="Instruction bytes represented as lowercase hex.")


class DisassemblySection(BaseModel):
    """Disassembly coverage and decoding observations for one code section."""

    name: str
    status: AnalysisStatus
    processed_bytes: int
    instruction_count: int
    invalid_bytes: int
    truncated: bool


class DisassemblyResult(BaseModel):
    """Bounded Capstone output and per-section coverage."""

    status: AnalysisStatus
    instruction_count: int
    processed_bytes: int
    max_instructions: int
    max_processed_bytes: int
    sections: list[DisassemblySection] = Field(
        default_factory=_new_disassembly_sections
    )
    instructions: list[Instruction] = Field(default_factory=_new_instructions)


class FunctionRecord(BaseModel):
    """Function evidence, including the method used to identify it."""

    name: str
    start_address: int | None
    end_address: int | None = Field(
        default=None, description="Exclusive end address when the range is known."
    )
    size_bytes: int | None = None
    section: str | None = None
    instruction_count: int | None = None
    classification: Literal["confirmed", "symbol_derived"]
    source: str
    identification: (
        Literal["symbol_name", "tool_detected", "import_stub"] | None
    ) = Field(
        default=None,
        description=(
            "How Ghidra identified the function: a name stored in the file, "
            "automatic detection, or a stub that forwards to an imported function."
        ),
    )
    imported: bool | None = None
    exported: bool | None = None
    library: str | None = None


class HeuristicCodeRegion(BaseModel):
    """An executable section range, explicitly not asserted to be a function."""

    name: str
    start_address: int
    end_address: int
    basis: str = "executable_section"
    classification: Literal["heuristic_code_region"] = "heuristic_code_region"


class FunctionAnalysisResult(BaseModel):
    """Symbol-derived and confirmed function evidence."""

    status: AnalysisStatus
    functions: list[FunctionRecord] = Field(default_factory=_new_function_records)
    heuristic_code_regions: list[HeuristicCodeRegion] = Field(
        default_factory=_new_code_regions
    )
    symbols_scanned: int = 0
    results_truncated: bool = False


class GhidraResult(BaseModel):
    """Ghidra availability and headless execution status."""

    available: bool
    status: AnalysisStatus
    error: AnalysisMessage | None = None
    return_code: int | None = None
    functions: list[FunctionRecord] = Field(default_factory=_new_function_records)
    output_truncated: bool = False


class DecompiledFunction(BaseModel):
    """C-like pseudocode returned by Ghidra for one function."""

    name: str
    start_address: int | None
    status: AnalysisStatus
    pseudocode: str | None = None


class DecompilationResult(BaseModel):
    """Bounded decompilation output."""

    status: AnalysisStatus
    functions: list[DecompiledFunction] = Field(
        default_factory=_new_decompiled_functions
    )
    output_truncated: bool = False


class ReverseEngineeringReport(BaseModel):
    """Complete Module 3 response for a stored sample."""

    sample_id: str
    file_format: Literal["PE", "ELF"]
    architecture: str | None
    bitness: int | None
    endianness: Literal["little", "big"] | None = None
    status: AnalysisStatus
    disassembly: DisassemblyResult
    function_analysis: FunctionAnalysisResult
    ghidra: GhidraResult
    decompilation: DecompilationResult
    errors: list[AnalysisMessage] = Field(default_factory=_new_analysis_messages)
    warnings: list[AnalysisMessage] = Field(default_factory=_new_analysis_messages)
