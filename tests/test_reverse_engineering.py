"""Tests for bounded PE/ELF reverse engineering and optional Ghidra integration."""

import io
import json
import struct
import subprocess
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api.routes.reverse_engineering import reverse_engineering_manager
from app.main import app
from app.reverse_engineering.disassembly import CapstoneDisassembler
from app.reverse_engineering.functions import FunctionAnalyzer
from app.reverse_engineering.ghidra import GhidraConfig, GhidraRunner
from app.reverse_engineering.manager import ReverseEngineeringLimits
from app.reverse_engineering.metadata import (
    BinaryMetadataError,
    detect_binary_metadata,
)
from app.services import upload_service
from binary_fixtures import build_elf, build_pe

client = TestClient(app)


def write_sample(tmp_path: Path, content: bytes, suffix: str = ".bin") -> Path:
    sample_path = tmp_path / f"synthetic{suffix}"
    sample_path.write_bytes(content)
    return sample_path


def build_elf32(machine_type: int = 3) -> bytes:
    """Build a benign ELF32 header without a section table."""
    data = bytearray(52)
    data[:16] = b"\x7fELF" + bytes((1, 1, 1, 0, 0)) + bytes(7)
    struct.pack_into("<HHI", data, 16, 2, machine_type, 1)
    struct.pack_into("<I", data, 24, 0x1000)
    struct.pack_into("<H", data, 40, 52)
    struct.pack_into("<H", data, 46, 40)
    return bytes(data)


@pytest.mark.parametrize(
    ("content", "file_format", "architecture", "bitness"),
    [
        (build_pe(), "PE", "x86", 32),
        (build_pe(machine_type=0x8664), "PE", "x86_64", 64),
        (build_elf32(), "ELF", "x86", 32),
        (build_elf(with_sections=False), "ELF", "x86_64", 64),
    ],
)
def test_architecture_detection(
    tmp_path: Path, content: bytes, file_format: str, architecture: str, bitness: int
) -> None:
    metadata = detect_binary_metadata(write_sample(tmp_path, content), file_format)

    assert metadata.architecture == architecture
    assert metadata.bitness == bitness
    assert metadata.supported_architecture is True


@pytest.mark.parametrize(
    ("content", "file_format"),
    [
        (build_pe(machine_type=0x01C0), "PE"),
        (build_elf32(machine_type=40), "ELF"),
        (build_elf(machine_type=183), "ELF"),
    ],
)
def test_unsupported_architectures_are_reported_without_guessing(
    tmp_path: Path, content: bytes, file_format: str
) -> None:
    metadata = detect_binary_metadata(write_sample(tmp_path, content), file_format)

    assert metadata.supported_architecture is False
    assert CapstoneDisassembler().analyze(
        write_sample(tmp_path, content), metadata
    ).status == "unsupported"


@pytest.mark.parametrize(("content", "file_format"), [(b"MZ", "PE"), (b"\x7fELF", "ELF")])
def test_malformed_headers_are_rejected_safely(
    tmp_path: Path, content: bytes, file_format: str
) -> None:
    with pytest.raises(BinaryMetadataError):
        detect_binary_metadata(write_sample(tmp_path, content), file_format)


def test_disassembles_executable_pe_section(tmp_path: Path) -> None:
    sample = write_sample(
        tmp_path, build_pe(executable=True, with_import=False), ".exe"
    )
    metadata = detect_binary_metadata(sample, "PE")

    result = CapstoneDisassembler().analyze(sample, metadata)

    assert result.status == "completed"
    assert result.instruction_count > 0
    assert result.instructions[0].address == 0x401000
    assert result.instructions[0].mnemonic == "nop"
    assert result.instructions[0].bytes == "90"
    assert result.sections[0].name == ".text"


def test_disassembles_executable_elf_section(tmp_path: Path) -> None:
    sample = write_sample(
        tmp_path, build_elf(executable=True, with_import=False), ".elf"
    )
    metadata = detect_binary_metadata(sample, "ELF")

    result = CapstoneDisassembler().analyze(sample, metadata)

    assert result.status == "completed"
    assert result.instruction_count == 2
    assert [item.mnemonic for item in result.instructions] == ["nop", "ret"]
    assert result.instructions[0].address == 0x1000


def test_invalid_instruction_bytes_are_skipped_and_counted(tmp_path: Path) -> None:
    sample = write_sample(
        tmp_path,
        build_pe(
            executable=True,
            with_import=False,
            code=b"\xe8\x90\xc3",
        ),
        ".exe",
    )
    metadata = detect_binary_metadata(sample, "PE")

    result = CapstoneDisassembler().analyze(sample, metadata)

    assert result.instruction_count > 0
    assert result.sections[0].invalid_bytes > 0
    assert result.status == "partial"


def test_instruction_and_byte_limits_are_enforced(tmp_path: Path) -> None:
    sample = write_sample(
        tmp_path,
        build_pe(
            executable=True,
            with_import=False,
            code=b"\x90\xc3\x90\xc3",
        ),
        ".exe",
    )
    metadata = detect_binary_metadata(sample, "PE")

    one_instruction = CapstoneDisassembler(max_instructions=1).analyze(
        sample, metadata
    )
    one_byte = CapstoneDisassembler(max_processed_bytes=1).analyze(sample, metadata)

    assert one_instruction.instruction_count == 1
    assert one_instruction.status == "partial"
    assert one_byte.processed_bytes == 1
    assert one_byte.sections[0].truncated is True


def test_non_executable_sections_are_not_disassembled(tmp_path: Path) -> None:
    from dataclasses import replace

    sample = write_sample(tmp_path, build_pe(), ".exe")
    metadata = detect_binary_metadata(sample, "PE")
    no_execute = replace(
        metadata,
        sections=tuple(replace(section, executable=False) for section in metadata.sections),
    )

    result = CapstoneDisassembler().analyze(sample, no_execute)

    assert result.status == "empty"
    assert result.instructions == []
    assert result.processed_bytes == 0


def test_symbol_function_metadata_and_instruction_count(tmp_path: Path) -> None:
    sample = write_sample(
        tmp_path,
        build_elf(
            executable=True,
            with_import=False,
            with_function_symbol=True,
            code=b"\x90\xc3",
        ),
        ".elf",
    )
    metadata = detect_binary_metadata(sample, "ELF")
    disassembly = CapstoneDisassembler().analyze(sample, metadata)

    result = FunctionAnalyzer().analyze(sample, metadata, disassembly)

    assert result.status == "completed"
    assert result.functions[0].name == "demo"
    assert result.functions[0].classification == "symbol_derived"
    assert result.functions[0].source == "elf_dynsym"
    assert result.functions[0].start_address == 0x1000
    assert result.functions[0].size_bytes == 2
    assert result.functions[0].instruction_count == 2
    assert result.functions[0].exported is True


def test_missing_symbols_produce_explicit_heuristic_code_region(
    tmp_path: Path,
) -> None:
    sample = write_sample(
        tmp_path, build_elf(executable=True, with_import=False), ".elf"
    )
    metadata = detect_binary_metadata(sample, "ELF")
    disassembly = CapstoneDisassembler().analyze(sample, metadata)

    result = FunctionAnalyzer().analyze(sample, metadata, disassembly)

    assert result.status == "empty"
    assert result.functions == []
    assert result.heuristic_code_regions[0].classification == "heuristic_code_region"
    assert result.heuristic_code_regions[0].start_address == 0x1000


def test_pe_imports_and_exports_are_labeled_as_symbol_derived(
    tmp_path: Path,
) -> None:
    imported_sample = write_sample(tmp_path, build_pe(), ".exe")
    imported_metadata = detect_binary_metadata(imported_sample, "PE")
    imported_disassembly = CapstoneDisassembler().analyze(
        imported_sample, imported_metadata
    )
    imported_result = FunctionAnalyzer().analyze(
        imported_sample, imported_metadata, imported_disassembly
    )

    exported_sample = write_sample(
        tmp_path, build_pe(with_import=False, with_export=True), ".dll"
    )
    exported_metadata = detect_binary_metadata(exported_sample, "PE")
    exported_disassembly = CapstoneDisassembler().analyze(
        exported_sample, exported_metadata
    )
    exported_result = FunctionAnalyzer().analyze(
        exported_sample, exported_metadata, exported_disassembly
    )

    imported_function = next(
        function for function in imported_result.functions if function.name == "CreateFileW"
    )
    exported_function = next(
        function for function in exported_result.functions if function.name == "demo_export"
    )
    assert imported_function.classification == "symbol_derived"
    assert imported_function.imported is True
    assert imported_function.library == "KERNEL32.dll"
    assert exported_function.classification == "symbol_derived"
    assert exported_function.imported is False
    assert exported_function.exported is True
    assert exported_function.start_address == 0x401080


def test_elf_undefined_function_symbol_is_labeled_imported(
    tmp_path: Path,
) -> None:
    sample = write_sample(
        tmp_path, build_elf(with_import=True), ".elf"
    )
    metadata = detect_binary_metadata(sample, "ELF")
    disassembly = CapstoneDisassembler().analyze(sample, metadata)

    result = FunctionAnalyzer().analyze(sample, metadata, disassembly)

    imported_function = next(
        function for function in result.functions if function.name == "puts"
    )
    assert imported_function.start_address is None
    assert imported_function.imported is True
    assert imported_function.exported is False
    assert imported_function.library is None


def test_ghidra_unavailable_and_invalid_configuration_are_explicit(
    tmp_path: Path,
) -> None:
    sample = write_sample(tmp_path, build_pe(), ".exe")
    missing = GhidraRunner(GhidraConfig()).analyze(sample, str(uuid4()), None)
    invalid = GhidraRunner(
        GhidraConfig(headless_path=tmp_path / "missing-headless.exe")
    ).analyze(sample, str(uuid4()), None)

    assert missing[0].status == "unavailable"
    assert missing[0].error is not None
    assert missing[0].error.code == "ghidra_not_configured"
    assert invalid[0].status == "unavailable"
    assert invalid[0].error is not None
    assert invalid[0].error.code == "invalid_configuration"


class _FakeProcess:
    """Mock process that optionally writes a Ghidra JSON result."""

    def __init__(
        self,
        command: list[str],
        *,
        return_code: int = 0,
        stdout: bytes = b"",
        stderr: bytes = b"",
        output_document: dict[str, Any] | None = None,
        timeout: bool = False,
    ) -> None:
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.return_code = return_code
        self.timeout = timeout
        self.killed = False
        if output_document is not None:
            output_index = command.index("-postScript") + 2
            Path(command[output_index]).write_text(
                json.dumps(output_document), encoding="utf-8"
            )

    def wait(self, timeout: int | None = None) -> int:
        if self.timeout and timeout is not None and not self.killed:
            raise subprocess.TimeoutExpired("ghidra", timeout)
        return self.return_code

    def kill(self) -> None:
        self.killed = True


def test_ghidra_success_exports_confirmed_functions_and_pseudocode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = write_sample(tmp_path, build_pe(), ".exe")
    headless = tmp_path / "analyzeHeadless.exe"
    headless.write_bytes(b"mock executable")
    output = {
        "truncated": False,
        "functions": [
            {
                "name": "entry",
                "address": "0x401000",
                "size": 4,
                "instruction_count": 2,
                "external": False,
                "decompilation_status": "completed",
                "pseudocode": "int entry(void) { return 0; }",
            }
        ],
    }
    captured_workdirs: list[Path] = []
    captured_commands: list[list[str]] = []

    def fake_popen(command: list[str], **kwargs: Any) -> _FakeProcess:
        captured_workdirs.append(Path(kwargs["cwd"]))
        captured_commands.append(command)
        assert kwargs["shell"] is False
        return _FakeProcess(command, output_document=output)

    monkeypatch.setattr("app.reverse_engineering.ghidra.subprocess.Popen", fake_popen)
    runner = GhidraRunner(
        GhidraConfig(headless_path=headless, temp_root=tmp_path)
    )

    ghidra_result, decompilation = runner.analyze(
        sample, str(uuid4()), detect_binary_metadata(sample, "PE")
    )

    assert ghidra_result.available is True
    assert ghidra_result.status == "completed"
    assert ghidra_result.functions[0].classification == "confirmed"
    assert decompilation.status == "completed"
    assert decompilation.functions[0].pseudocode == "int entry(void) { return 0; }"
    assert captured_workdirs
    assert captured_commands[0][0] == str(headless.resolve())
    assert captured_commands[0][captured_commands[0].index("-import") + 1] == str(
        sample.resolve()
    )
    assert not captured_workdirs[0].exists()


def test_ghidra_timeout_and_nonzero_exit_are_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = write_sample(tmp_path, build_pe(), ".exe")
    headless = tmp_path / "analyzeHeadless.exe"
    headless.touch()

    timed_out_workdirs: list[Path] = []

    def timeout_process(command: list[str], **kwargs: Any) -> _FakeProcess:
        timed_out_workdirs.append(Path(kwargs["cwd"]))
        return _FakeProcess(command, timeout=True, return_code=-9)

    monkeypatch.setattr(
        "app.reverse_engineering.ghidra.subprocess.Popen", timeout_process
    )
    timeout_result = GhidraRunner(
        GhidraConfig(headless_path=headless, timeout_seconds=1, temp_root=tmp_path)
    ).analyze(sample, str(uuid4()), None)

    monkeypatch.setattr(
        "app.reverse_engineering.ghidra.subprocess.Popen",
        lambda *args, **kwargs: _FakeProcess(args[0], return_code=1),
    )
    failed_result = GhidraRunner(
        GhidraConfig(headless_path=headless, temp_root=tmp_path)
    ).analyze(sample, str(uuid4()), None)

    assert timeout_result[0].status == "failed"
    assert timeout_result[0].error is not None
    assert timeout_result[0].error.code == "ghidra_timeout"
    assert timed_out_workdirs and not timed_out_workdirs[0].exists()
    assert failed_result[0].status == "failed"
    assert failed_result[0].error is not None
    assert failed_result[0].error.code == "ghidra_failed"


def test_ghidra_output_limit_and_invalid_json_are_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = write_sample(tmp_path, build_pe(), ".exe")
    headless = tmp_path / "analyzeHeadless.exe"
    headless.touch()
    monkeypatch.setattr(
        "app.reverse_engineering.ghidra.subprocess.Popen",
        lambda *args, **kwargs: _FakeProcess(
            args[0],
            stdout=b"x" * 100,
            output_document={"functions": [], "truncated": False},
        ),
    )
    long_log = GhidraRunner(
        GhidraConfig(headless_path=headless, max_output_bytes=10, temp_root=tmp_path)
    ).analyze(sample, str(uuid4()), None)
    monkeypatch.setattr("app.reverse_engineering.ghidra._MAX_GHIDRA_JSON_BYTES", 10)
    limited = GhidraRunner(
        GhidraConfig(headless_path=headless, max_output_bytes=10, temp_root=tmp_path)
    ).analyze(sample, str(uuid4()), None)

    monkeypatch.setattr(
        "app.reverse_engineering.ghidra._MAX_GHIDRA_JSON_BYTES", 8 * 1024 * 1024
    )

    def write_invalid_json(command: list[str], **kwargs: Any) -> _FakeProcess:
        output_index = command.index("-postScript") + 2
        Path(command[output_index]).write_text("{invalid", encoding="utf-8")
        return _FakeProcess(command)

    monkeypatch.setattr(
        "app.reverse_engineering.ghidra.subprocess.Popen", write_invalid_json
    )
    malformed = GhidraRunner(
        GhidraConfig(headless_path=headless, temp_root=tmp_path)
    ).analyze(sample, str(uuid4()), None)

    # A long log must not discard a valid result; an oversized result is refused.
    assert long_log[0].status == "completed"
    assert limited[0].status == "failed"
    assert limited[0].error is not None
    assert limited[0].error.code == "ghidra_output_limit"
    assert malformed[0].status == "failed"
    assert malformed[0].error is not None
    assert malformed[0].error.code == "ghidra_output_invalid"


def test_ghidra_windows_batch_launcher_uses_argument_sequence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = GhidraConfig(headless_path=tmp_path / "analyzeHeadless.bat")
    runner = GhidraRunner(config)
    sample = write_sample(tmp_path, b"")
    captured: dict[str, object] = {}

    def fake_popen(command: list[str], **kwargs: Any) -> _FakeProcess:
        captured["command"] = command
        captured["shell"] = kwargs["shell"]
        return _FakeProcess(command)

    monkeypatch.setattr("app.reverse_engineering.ghidra.os.name", "nt")
    monkeypatch.setattr("app.reverse_engineering.ghidra.subprocess.Popen", fake_popen)

    runner._run(["analyzeHeadless.bat", "workspace", "project"], tmp_path)

    assert captured["shell"] is True
    assert captured["command"] == ["analyzeHeadless.bat", "workspace", "project"]


@pytest.fixture
def samples_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    return tmp_path


def test_reverse_engineering_endpoint_validates_sample_uuid(
    samples_dir: Path,
) -> None:
    invalid = client.post("/samples/not-a-uuid/reverse-engineering")
    missing = client.post(f"/samples/{uuid4()}/reverse-engineering")

    assert invalid.status_code == 400
    assert missing.status_code == 404


def test_reverse_engineering_endpoint_returns_structured_partial_result(
    samples_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        reverse_engineering_manager,
        "_ghidra_runner",
        GhidraRunner(GhidraConfig()),
    )
    sample_id = str(uuid4())
    sample = samples_dir / f"{sample_id}.exe"
    sample.write_bytes(build_pe(executable=True))

    response = client.post(f"/samples/{sample_id}/reverse-engineering")
    result = response.json()

    assert response.status_code == 200
    assert result["sample_id"] == sample_id
    assert result["file_format"] == "PE"
    assert result["architecture"] == "x86"
    assert result["bitness"] == 32
    assert result["disassembly"]["instruction_count"] > 0
    assert result["function_analysis"]["heuristic_code_regions"][0][
        "classification"
    ] == "heuristic_code_region"
    assert result["ghidra"]["available"] is False
    assert result["ghidra"]["status"] == "unavailable"
    assert result["decompilation"]["status"] == "unavailable"
    assert result["status"] == "partial"


def test_component_failure_does_not_prevent_function_metadata(
    samples_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        reverse_engineering_manager,
        "_ghidra_runner",
        GhidraRunner(GhidraConfig()),
    )
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}.elf").write_bytes(
        build_elf(with_import=True)
    )

    class BrokenDisassembler:
        def analyze(self, sample_path: Path, metadata: object) -> None:
            raise RuntimeError("decoder failed")

    monkeypatch.setattr(
        reverse_engineering_manager, "_disassembler", BrokenDisassembler()
    )
    response = client.post(f"/samples/{sample_id}/reverse-engineering")
    result = response.json()

    assert response.status_code == 200
    assert result["disassembly"]["status"] == "failed"
    assert result["function_analysis"]["functions"][0]["name"] == "puts"
    assert result["function_analysis"]["functions"][0]["imported"] is True
    assert "D:\\BinaryLens" not in response.text


def test_reverse_engineering_endpoint_sanitizes_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(sample_id: str) -> None:
        assert sample_id
        raise RuntimeError("private path D:\\sensitive\\sample.exe")

    monkeypatch.setattr(reverse_engineering_manager, "analyze", fail)
    response = client.post(f"/samples/{uuid4()}/reverse-engineering")

    assert response.status_code == 500
    assert response.json()["detail"] == (
        "Reverse-engineering request could not be completed."
    )
    assert "sensitive" not in response.text


def test_limits_reject_unbounded_configuration() -> None:
    with pytest.raises(ValueError):
        ReverseEngineeringLimits(max_instructions=250_001)
    with pytest.raises(ValueError):
        GhidraConfig(timeout_seconds=601)
