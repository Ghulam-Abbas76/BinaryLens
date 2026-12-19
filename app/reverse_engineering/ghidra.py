"""Optional Ghidra headless analysis and bounded pseudocode extraction."""

import json
import logging
import os
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from app.reverse_engineering.metadata import BinaryMetadata
from app.reverse_engineering.models import (
    AnalysisMessage,
    AnalysisStatus,
    DecompiledFunction,
    DecompilationResult,
    FunctionRecord,
    GhidraResult,
)

logger = logging.getLogger(__name__)

_MAX_HEADLESS_TIMEOUT = 600
_MAX_CAPTURE_BYTES = 1_048_576
_MAX_GHIDRA_JSON_BYTES = 8 * 1024 * 1024
_MAX_TOTAL_PSEUDOCODE_CHARS = 1_000_000
# Share of the time limit given to auto-analysis; the rest is for exporting results.
_ANALYSIS_TIME_SHARE = 0.6
_PIPE_CLOSE_GRACE_SECONDS = 10
_WINDOWS_GHIDRA_HOME = Path(r"D:\Tools\ghidra")


@dataclass(frozen=True)
class GhidraConfig:
    """Ghidra executable paths and execution/output ceilings."""

    headless_path: Path | None = None
    install_dir: Path | None = None
    timeout_seconds: int = 120
    max_output_bytes: int = _MAX_CAPTURE_BYTES
    max_functions: int = 200
    max_pseudocode_chars: int = 20_000
    temp_root: Path | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.timeout_seconds <= _MAX_HEADLESS_TIMEOUT:
            raise ValueError("Ghidra timeout must be between 1 and 600 seconds.")
        if not 1 <= self.max_output_bytes <= _MAX_CAPTURE_BYTES:
            raise ValueError("Ghidra output limit must be between 1 byte and 1 MiB.")
        if not 1 <= self.max_functions <= 1_000:
            raise ValueError("Ghidra function limit must be between 1 and 1000.")
        if not 1 <= self.max_pseudocode_chars <= 100_000:
            raise ValueError("Ghidra pseudocode limit must be between 1 and 100000.")

    @classmethod
    def from_environment(cls) -> "GhidraConfig":
        """Read optional paths and bounded controls from BinaryLens environment."""
        timeout = _read_bounded_integer(
            "BINARYLENS_GHIDRA_TIMEOUT", 120, 1, _MAX_HEADLESS_TIMEOUT
        )
        return cls(
            headless_path=_path_from_environment("BINARYLENS_GHIDRA_HEADLESS"),
            install_dir=(
                _path_from_environment("BINARYLENS_GHIDRA_HOME")
                or _default_install_dir()
            ),
            timeout_seconds=timeout,
            max_functions=_read_bounded_integer(
                "BINARYLENS_GHIDRA_MAX_FUNCTIONS", 200, 1, 1_000
            ),
            max_pseudocode_chars=_read_bounded_integer(
                "BINARYLENS_GHIDRA_MAX_PSEUDOCODE_CHARS", 20_000, 1, 100_000
            ),
        )


class GhidraRunner:
    """Invoke Ghidra as a static headless analyzer with isolated project state."""

    def __init__(self, config: GhidraConfig | None = None) -> None:
        self.config = config or GhidraConfig.from_environment()

    def analyze(
        self,
        sample_path: Path,
        sample_id: str,
        metadata: BinaryMetadata | None,
    ) -> tuple[GhidraResult, DecompilationResult]:
        """Run the local headless tool, never the uploaded executable itself."""
        headless_path, config_error = self._resolve_headless()
        if headless_path is None:
            ghidra_result = GhidraResult(
                available=False,
                status="unavailable",
                error=AnalysisMessage(
                    code=config_error or "ghidra_not_configured",
                    message=(
                        "Ghidra is not configured."
                        if config_error == "ghidra_not_configured"
                        else "Ghidra configuration is invalid or unavailable."
                    ),
                ),
            )
            return ghidra_result, DecompilationResult(status="unavailable")

        script_directory = Path(__file__).parent / "ghidra_scripts"
        script_path = script_directory / "BinaryLensExport.java"
        if not script_path.is_file():
            return self._failure(
                "ghidra_script_unavailable",
                "The Ghidra export script is unavailable.",
                available=True,
            )

        try:
            with tempfile.TemporaryDirectory(
                prefix="binarylens-ghidra-",
                dir=str(self.config.temp_root) if self.config.temp_root else None,
                ignore_cleanup_errors=True,
            ) as temporary_directory:
                work_directory = Path(temporary_directory)
                project_name = f"sample_{sample_id.replace('-', '')}"
                json_output = work_directory / "analysis.json"
                command = [
                    str(headless_path),
                    str(work_directory),
                    project_name,
                    "-import",
                    str(sample_path),
                    *_loader_arguments(metadata),
                    "-analysisTimeoutPerFile",
                    str(max(1, int(self.config.timeout_seconds * _ANALYSIS_TIME_SHARE))),
                    "-scriptPath",
                    str(script_directory),
                    "-postScript",
                    script_path.name,
                    str(json_output),
                    str(self.config.max_functions),
                    str(self.config.max_pseudocode_chars),
                    str(_export_deadline_ms(self.config.timeout_seconds)),
                ]
                process_status, return_code, log_truncated = self._run(
                    command, work_directory
                )
                if process_status == "timeout":
                    return self._failure(
                        "ghidra_timeout",
                        "Ghidra analysis exceeded its execution time limit.",
                        available=True,
                        status="failed",
                        return_code=return_code,
                    )
                if log_truncated:
                    # Log text is not a result, so a long log must not discard one.
                    logger.info("Ghidra log output was longer than the kept excerpt.")
                if return_code != 0:
                    logger.warning(
                        "Ghidra returned exit status %s for sample %s.",
                        return_code,
                        sample_id,
                    )
                    return self._failure(
                        "ghidra_failed",
                        "Ghidra headless analysis did not complete successfully.",
                        available=True,
                        return_code=return_code,
                    )
                if (
                    json_output.is_file()
                    and json_output.stat().st_size > _MAX_GHIDRA_JSON_BYTES
                ):
                    return self._failure(
                        "ghidra_output_limit",
                        "Ghidra output exceeded the configured limit.",
                        available=True,
                        return_code=return_code,
                        output_truncated=True,
                    )
                if not json_output.is_file():
                    return self._failure(
                        "ghidra_output_invalid",
                        "Ghidra did not produce a valid bounded analysis result.",
                        available=True,
                        return_code=return_code,
                    )
                try:
                    document = json.loads(json_output.read_text(encoding="utf-8"))
                except (OSError, UnicodeError, json.JSONDecodeError):
                    return self._failure(
                        "ghidra_output_invalid",
                        "Ghidra did not produce a valid analysis result.",
                        available=True,
                        return_code=return_code,
                    )
                return self._parse_output(
                    document, metadata, return_code
                )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("Could not start Ghidra headless analysis: %s", type(exc).__name__)
            return self._failure(
                "ghidra_launch_failed",
                "Ghidra headless analysis could not be started.",
                available=True,
            )

    def _resolve_headless(self) -> tuple[Path | None, str | None]:
        if self.config.headless_path is not None:
            candidate = self.config.headless_path.expanduser()
            if candidate.is_file():
                return candidate.resolve(), None
            return None, "invalid_configuration"
        if self.config.install_dir is not None:
            filename = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
            candidate = self.config.install_dir.expanduser() / "support" / filename
            if candidate.is_file():
                return candidate.resolve(), None
            return None, "invalid_configuration"
        return None, "ghidra_not_configured"

    def _run(
        self, command: list[str], working_directory: Path
    ) -> tuple[str, int | None, bool]:
        """Drain both process pipes while capping retained output and enforcing timeout."""
        process = subprocess.Popen(
            command,
            cwd=str(working_directory),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            # Windows batch launchers require cmd.exe; a list lets Python quote
            # arguments instead of concatenating an unescaped command string.
            shell=os.name == "nt" and Path(command[0]).suffix.lower() == ".bat",
            # A separate process group lets a timeout stop Java on POSIX systems.
            start_new_session=os.name != "nt",
        )
        if process.stdout is None or process.stderr is None:
            _kill_process_tree(process)
            process.wait()
            raise OSError("Could not capture Ghidra output.")

        overflow = threading.Event()
        stdout_capture = bytearray()
        stderr_capture = bytearray()

        def drain(stream: Any, capture: bytearray) -> None:
            while True:
                try:
                    chunk = stream.read(8192)
                except (OSError, ValueError):
                    return
                if not chunk:
                    return
                remaining = self.config.max_output_bytes - len(capture)
                if remaining > 0:
                    capture.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    overflow.set()

        stdout_thread = threading.Thread(
            target=drain, args=(process.stdout, stdout_capture), daemon=True
        )
        stderr_thread = threading.Thread(
            target=drain, args=(process.stderr, stderr_capture), daemon=True
        )
        stdout_thread.start()
        stderr_thread.start()
        try:
            return_code = process.wait(timeout=self.config.timeout_seconds)
            status = "completed"
        except subprocess.TimeoutExpired:
            _kill_process_tree(process)
            return_code = process.wait()
            status = "timeout"
        finally:
            # The pipes close when the whole process tree has ended. The bounded
            # wait keeps a surviving child from blocking the request.
            for thread, stream in (
                (stdout_thread, process.stdout),
                (stderr_thread, process.stderr),
            ):
                thread.join(timeout=_PIPE_CLOSE_GRACE_SECONDS)
                if thread.is_alive():
                    logger.warning("A Ghidra output pipe stayed open after exit.")
                else:
                    stream.close()

        # Only bounded excerpts are retained; raw tool output is not returned to clients.
        logger.debug(
            "Ghidra process completed: stdout_bytes=%d stderr_bytes=%d",
            len(stdout_capture),
            len(stderr_capture),
        )
        return status, return_code, overflow.is_set()

    def _parse_output(
        self,
        document: object,
        metadata: BinaryMetadata | None,
        return_code: int,
    ) -> tuple[GhidraResult, DecompilationResult]:
        if not isinstance(document, dict):
            return self._failure(
                "ghidra_output_invalid",
                "Ghidra returned an unexpected result structure.",
                available=True,
                return_code=return_code,
            )
        result_document = cast(dict[str, object], document)
        raw_functions = result_document.get("functions")
        if not isinstance(raw_functions, list):
            return self._failure(
                "ghidra_output_invalid",
                "Ghidra returned an unexpected result structure.",
                available=True,
                return_code=return_code,
            )
        result_functions = cast(list[object], raw_functions)
        section_ranges = (
            [
                (section.address, section.address + section.byte_size, section.name)
                for section in metadata.sections
            ]
            if metadata
            else []
        )
        address_shift = _address_shift(result_document, metadata)
        functions: list[FunctionRecord] = []
        decompiled: list[DecompiledFunction] = []
        total_chars = 0
        any_decompilation_failure = False
        output_truncated = result_document.get("truncated") is True
        for raw_item in result_functions[: self.config.max_functions]:
            if not isinstance(raw_item, dict):
                continue
            item = cast(dict[str, object], raw_item)
            name = _bounded_string(item.get("name"), 1_024, "FUN_unknown")
            address = _parse_address(item.get("address"))
            if address is not None and address >= address_shift:
                address -= address_shift
            import_stub = item.get("import_stub") is True
            raw_size = item.get("size")
            size = raw_size if isinstance(raw_size, int) and raw_size > 0 else None
            status_value = item.get("decompilation_status")
            code_value = item.get("pseudocode")
            code: str | None = code_value if isinstance(code_value, str) else None
            if code is not None:
                remaining = _MAX_TOTAL_PSEUDOCODE_CHARS - total_chars
                if remaining <= 0:
                    code = None
                    output_truncated = True
                    decomp_status: AnalysisStatus = "partial"
                else:
                    if len(code) > remaining:
                        code = code[:remaining]
                        output_truncated = True
                    if len(code) > self.config.max_pseudocode_chars:
                        code = code[: self.config.max_pseudocode_chars]
                        output_truncated = True
                    total_chars += len(code)
                    decomp_status = (
                        "completed"
                        if status_value == "completed"
                        else "failed"
                    )
            elif status_value == "skipped":
                decomp_status = "unavailable"
            else:
                decomp_status = "failed"
            if decomp_status == "failed":
                any_decompilation_failure = True
            section_name = next(
                (
                    candidate_name
                    for start, end, candidate_name in section_ranges
                    if address is not None and start <= address < end
                ),
                None,
            )
            functions.append(
                FunctionRecord(
                    name=name,
                    start_address=address,
                    end_address=address + size if address is not None and size else None,
                    size_bytes=size,
                    section=section_name,
                    instruction_count=_optional_integer(
                        item.get("instruction_count")
                    ),
                    classification="confirmed",
                    source="ghidra",
                    identification=(
                        "import_stub"
                        if import_stub
                        else "tool_detected"
                        if item.get("auto_detected") is True
                        else "symbol_name"
                        if item.get("auto_detected") is False
                        else None
                    ),
                    imported=import_stub or bool(item.get("external", False)),
                    exported=None,
                )
            )
            decompiled.append(
                DecompiledFunction(
                    name=name,
                    start_address=address,
                    status=decomp_status,
                    pseudocode=code,
                )
            )
        if len(result_functions) > self.config.max_functions:
            output_truncated = True
        if output_truncated or any_decompilation_failure:
            decompilation_status: AnalysisStatus = "partial" if decompiled else "failed"
            ghidra_status: AnalysisStatus = "partial"
        elif decompiled:
            decompilation_status = "completed"
            ghidra_status = "completed"
        else:
            decompilation_status = "empty"
            ghidra_status = "completed"
        if decompiled and all(item.status == "unavailable" for item in decompiled):
            decompilation_status = "failed"
        error: AnalysisMessage | None = None
        if result_document.get("analysis_timed_out") is True:
            ghidra_status = "partial"
            if decompilation_status != "failed":
                decompilation_status = "partial" if decompiled else "failed"
            error = AnalysisMessage(
                code="ghidra_analysis_incomplete",
                message=(
                    "Ghidra reached its analysis time limit. Functions may be "
                    "missing and pseudocode may be less accurate."
                ),
            )
        return (
            GhidraResult(
                available=True,
                status=ghidra_status,
                error=error,
                return_code=return_code,
                functions=functions,
                output_truncated=output_truncated,
            ),
            DecompilationResult(
                status=decompilation_status,
                functions=decompiled,
                output_truncated=output_truncated,
            ),
        )

    @staticmethod
    def _failure(
        code: str,
        message: str,
        available: bool,
        status: AnalysisStatus = "failed",
        return_code: int | None = None,
        output_truncated: bool = False,
    ) -> tuple[GhidraResult, DecompilationResult]:
        return (
            GhidraResult(
                available=available,
                status=status,
                error=AnalysisMessage(code=code, message=message),
                return_code=return_code,
                output_truncated=output_truncated,
            ),
            DecompilationResult(
                status=status,
                output_truncated=output_truncated,
            ),
        )


def _kill_process_tree(process: "subprocess.Popen[bytes]") -> None:
    """Stop the launcher and the Java process it started, then nothing else."""
    process_id = getattr(process, "pid", None)
    try:
        if isinstance(process_id, int):
            if os.name == "nt":
                system_root = os.environ.get("SystemRoot", r"C:\Windows")
                subprocess.run(
                    [
                        str(Path(system_root) / "System32" / "taskkill.exe"),
                        "/F",
                        "/T",
                        "/PID",
                        str(process_id),
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=_PIPE_CLOSE_GRACE_SECONDS,
                    check=False,
                )
            else:
                os.killpg(process_id, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        logger.warning("The Ghidra process tree could not be stopped directly.")
    try:
        process.kill()
    except OSError:
        pass


def _loader_arguments(metadata: BinaryMetadata | None) -> list[str]:
    """Keep file addresses for ELF images linked at zero, which Ghidra would move."""
    if metadata is None or metadata.file_format != "ELF" or metadata.load_address != 0:
        return []
    return ["-loader", "ElfLoader", "-loader-imagebase", "0"]


def _address_shift(
    document: dict[str, object], metadata: BinaryMetadata | None
) -> int:
    """Return how far Ghidra moved the image from the addresses in the file."""
    image_base = _parse_address(document.get("image_base"))
    if image_base is None or metadata is None or metadata.load_address is None:
        return 0
    # Ghidra's base is the page that holds the first loadable byte.
    expected = metadata.load_address & ~0xFFF
    return image_base - expected if image_base > expected else 0


def _export_deadline_ms(timeout_seconds: int) -> int:
    """Wall-clock time at which the export script must finish writing."""
    margin = min(10.0, timeout_seconds * 0.1)
    return int((time.time() + timeout_seconds - margin) * 1_000)


def _read_bounded_integer(name: str, default: int, minimum: int, maximum: int) -> int:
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


def _path_from_environment(name: str) -> Path | None:
    value = os.environ.get(name)
    return Path(value).expanduser() if value else None


def _default_install_dir() -> Path | None:
    """Use the requested Windows install location when Ghidra is present."""
    if os.name == "nt" and _WINDOWS_GHIDRA_HOME.is_dir():
        return _WINDOWS_GHIDRA_HOME
    return None


def _bounded_string(value: Any, maximum: int, default: str) -> str:
    return value[:maximum] if isinstance(value, str) and value else default


def _parse_address(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16) if value.lower().startswith("0x") else int(value, 16)
        except ValueError:
            return None
    return None


def _optional_integer(value: object) -> int | None:
    return value if isinstance(value, int) else None
