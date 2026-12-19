"""Bounded x86 and x86-64 disassembly using Capstone."""

from pathlib import Path
from typing import Iterator, Protocol, cast

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from app.reverse_engineering.metadata import BinaryMetadata
from app.reverse_engineering.models import (
    AnalysisStatus,
    DisassemblyResult,
    DisassemblySection,
    Instruction,
)


class _CapstoneInstruction(Protocol):
    """Typed boundary for Capstone's runtime instruction objects."""

    address: int
    mnemonic: str
    op_str: str
    bytes: bytes
    size: int


class _CapstoneEngine(Protocol):
    """Typed boundary for the Capstone decoder, which has no bundled stubs."""

    def disasm(
        self, code: bytes, offset: int, count: int = 0
    ) -> Iterator[_CapstoneInstruction]: ...


class CapstoneDisassembler:
    """Disassemble executable section bytes within explicit request limits."""

    def __init__(
        self, max_instructions: int = 25_000, max_processed_bytes: int = 8 * 1024 * 1024
    ) -> None:
        if not 1 <= max_instructions <= 250_000:
            raise ValueError("max_instructions must be between 1 and 250000.")
        if not 1 <= max_processed_bytes <= 25 * 1024 * 1024:
            raise ValueError("max_processed_bytes must be between 1 and 25 MiB.")
        self.max_instructions = max_instructions
        self.max_processed_bytes = max_processed_bytes

    def analyze(self, sample_path: Path, metadata: BinaryMetadata) -> DisassemblyResult:
        """Return decoded instructions; non-executable sections are not read."""
        if not metadata.supported_architecture:
            return self._empty_result("unsupported")
        mode = CS_MODE_32 if metadata.bitness == 32 else CS_MODE_64
        engine = cast(_CapstoneEngine, Cs(CS_ARCH_X86, mode))
        instructions: list[Instruction] = []
        section_results: list[DisassemblySection] = []
        total_bytes = 0
        invalid_bytes_present = False
        has_truncated_section = False

        file_size = sample_path.stat().st_size
        with sample_path.open("rb") as sample:
            for section in metadata.sections:
                if not section.executable:
                    continue
                if len(instructions) >= self.max_instructions:
                    has_truncated_section = True
                    section_results.append(
                        DisassemblySection(
                            name=section.name,
                            status="partial",
                            processed_bytes=0,
                            instruction_count=0,
                            invalid_bytes=0,
                            truncated=True,
                        )
                    )
                    continue
                remaining_budget = self.max_processed_bytes - total_bytes
                if remaining_budget <= 0:
                    has_truncated_section = True
                    section_results.append(
                        DisassemblySection(
                            name=section.name,
                            status="partial",
                            processed_bytes=0,
                            instruction_count=0,
                            invalid_bytes=0,
                            truncated=True,
                        )
                    )
                    continue
                available_bytes = file_size - section.file_offset
                byte_count = min(section.byte_size, remaining_budget, available_bytes)
                if section.file_offset < 0 or (
                    available_bytes <= 0 and section.byte_size > 0
                ):
                    section_results.append(
                        DisassemblySection(
                            name=section.name,
                            status="failed",
                            processed_bytes=0,
                            instruction_count=0,
                            invalid_bytes=0,
                            truncated=False,
                        )
                    )
                    continue
                sample.seek(section.file_offset)
                data = sample.read(byte_count)
                if len(data) != byte_count:
                    section_results.append(
                        DisassemblySection(
                            name=section.name,
                            status="failed",
                            processed_bytes=len(data),
                            instruction_count=0,
                            invalid_bytes=0,
                            truncated=False,
                        )
                    )
                    total_bytes += len(data)
                    continue
                total_bytes += len(data)
                decoded, invalid_count, hit_limit = self._decode(
                    engine,
                    data,
                    section.address,
                    self.max_instructions - len(instructions),
                )
                instructions.extend(decoded)
                section_truncated = byte_count < section.byte_size or hit_limit
                section_status = (
                    "failed"
                    if invalid_count and not decoded
                    else "partial"
                    if invalid_count or section_truncated
                    else "completed"
                    if decoded
                    else "empty"
                )
                invalid_bytes_present = invalid_bytes_present or invalid_count > 0
                has_truncated_section = has_truncated_section or section_truncated
                section_results.append(
                    DisassemblySection(
                        name=section.name,
                        status=section_status,
                        processed_bytes=len(data),
                        instruction_count=len(decoded),
                        invalid_bytes=invalid_count,
                        truncated=section_truncated,
                    )
                )

        if not section_results:
            status = "empty"
        elif has_truncated_section or invalid_bytes_present or any(
            result.status == "failed" for result in section_results
        ):
            status = "partial" if instructions else "failed"
        elif instructions:
            status = "completed"
        else:
            status = "empty"
        return DisassemblyResult(
            status=status,
            instruction_count=len(instructions),
            processed_bytes=total_bytes,
            max_instructions=self.max_instructions,
            max_processed_bytes=self.max_processed_bytes,
            sections=section_results,
            instructions=instructions,
        )

    @staticmethod
    def _decode(
        engine: _CapstoneEngine,
        data: bytes,
        base_address: int,
        remaining_instructions: int,
    ) -> tuple[list[Instruction], int, bool]:
        """Skip undecodable bytes one at a time and continue bounded decoding."""
        decoded: list[Instruction] = []
        cursor = 0
        invalid_bytes = 0
        hit_limit = False
        while cursor < len(data):
            if len(decoded) >= remaining_instructions:
                hit_limit = True
                break
            starting_cursor = cursor
            for instruction in engine.disasm(
                data[cursor:],
                base_address + cursor,
                count=remaining_instructions - len(decoded),
            ):
                instruction_offset = instruction.address - base_address
                if instruction_offset > cursor:
                    invalid_bytes += instruction_offset - cursor
                decoded.append(
                    Instruction(
                        address=int(instruction.address),
                        mnemonic=instruction.mnemonic,
                        operands=instruction.op_str,
                        bytes=bytes(instruction.bytes).hex(),
                    )
                )
                cursor = instruction_offset + instruction.size
                if len(decoded) >= remaining_instructions:
                    hit_limit = cursor < len(data)
                    break
            if cursor == starting_cursor:
                invalid_bytes += 1
                cursor += 1
        return decoded, invalid_bytes, hit_limit

    def _empty_result(self, status: AnalysisStatus) -> DisassemblyResult:
        return DisassemblyResult(
            status=status,
            instruction_count=0,
            processed_bytes=0,
            max_instructions=self.max_instructions,
            max_processed_bytes=self.max_processed_bytes,
        )
