"""Regression tests for the defects recorded in AUDIT_REPORT.md.

Most tests read small compiled programs from tests/fixtures. Nothing is executed
except Ghidra itself, and those tests are skipped when Ghidra is not installed.
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from app.reverse_engineering.disassembly import CapstoneDisassembler
from app.reverse_engineering.ghidra import GhidraConfig, GhidraRunner
from app.reverse_engineering.manager import ReverseEngineeringManager, _overall_status
from app.reverse_engineering.metadata import detect_binary_metadata
from app.reverse_engineering.models import (
    AnalysisMessage,
    DecompilationResult,
    FunctionRecord,
    GhidraResult,
)
from app.security_protections.elf import ELFProtectionAnalyzer
from app.security_protections.pe import PEProtectionAnalyzer
from app.services import upload_service
from app.services.vulnerability_intelligence.correlation import correlate_candidates
from app.services.vulnerability_intelligence.manager import (
    VulnerabilityIntelligenceManager,
)
from app.services.vulnerability_intelligence.rules import evaluate_rules
from app.services.vulnerability_intelligence.severity import assessed_risk
from app.static_analysis.analyzers.imported_functions import ImportedFunctionsAnalyzer
from app.static_analysis.analyzers.strings import StringsAnalyzer
from app.static_analysis.manager import AnalysisManager

FIXTURES = Path(__file__).parent / "fixtures"
PIE_ELF = FIXTURES / "el32_pie.elf"
MINGW_EXE = FIXTURES / "mg_strip.exe"
FRONTEND = Path(__file__).resolve().parents[1] / "frontend"

_GHIDRA_AVAILABLE = (
    GhidraRunner(GhidraConfig.from_environment())._resolve_headless()[0] is not None
)
requires_ghidra = pytest.mark.skipif(
    not _GHIDRA_AVAILABLE, reason="Ghidra is not installed"
)


def _protections(results: list[Any]) -> dict[str, Any]:
    return {result.name: result for result in results}


def _sectionless_elf(tmp_path: Path) -> Path:
    """Build a 64-bit ELF whose dynamic data is reachable only by program header."""
    strings = b"\0libexample.so\0imported_call\0/opt/lib\0"
    string_offset, symbol_offset, hash_offset, dynamic_offset = 0x200, 0x300, 0x380, 0x400
    symbols = bytes(24) + struct.pack(
        "<IBBHQQ", strings.index(b"imported_call"), 0x12, 0, 0, 0, 0
    )
    tags = [
        (1, strings.index(b"libexample")),  # DT_NEEDED
        (29, strings.index(b"/opt/lib")),  # DT_RUNPATH
        (5, string_offset),  # DT_STRTAB
        (10, len(strings)),  # DT_STRSZ
        (6, symbol_offset),  # DT_SYMTAB
        (11, 24),  # DT_SYMENT
        (4, hash_offset),  # DT_HASH
        (30, 8),  # DT_FLAGS = DF_BIND_NOW
        (0, 0),
    ]
    dynamic = b"".join(struct.pack("<QQ", tag, value) for tag, value in tags)
    size = 0x600
    header = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 3, 62, 1, 0x100, 64, 0, 0, 64, 56, 4, 64, 0, 0
    )

    def program_header(kind: int, flags: int, offset: int, length: int) -> bytes:
        return struct.pack(
            "<IIQQQQQQ", kind, flags, offset, offset, offset, length, length, 8
        )

    data = bytearray(size)
    data[: len(header)] = header
    data[64 : 64 + 4 * 56] = (
        program_header(1, 5, 0, size)
        + program_header(2, 6, dynamic_offset, len(dynamic))
        + program_header(0x6474E552, 4, dynamic_offset, len(dynamic))
        + program_header(0x6474E551, 6, 0, 0)
    )
    data[string_offset : string_offset + len(strings)] = strings
    data[symbol_offset : symbol_offset + len(symbols)] = symbols
    data[hash_offset : hash_offset + 20] = struct.pack("<IIIII", 1, 2, 1, 0, 0)
    data[dynamic_offset : dynamic_offset + len(dynamic)] = dynamic
    sample = tmp_path / "sectionless.elf"
    sample.write_bytes(data)
    return sample


# --- H1 and H2: Ghidra addresses and function labels ----------------------------
def _parse(document: dict[str, object], sample: Path, file_format: Any) -> Any:
    runner = GhidraRunner(GhidraConfig(headless_path=Path("unused")))
    return runner._parse_output(
        document, detect_binary_metadata(sample, file_format), 0
    )[0]


def test_ghidra_addresses_are_moved_back_to_file_addresses() -> None:
    result = _parse(
        {
            "image_base": "0x10000",
            "functions": [{"name": "add_numbers", "address": "0x11000", "size": 9}],
        },
        PIE_ELF,
        "ELF",
    )

    assert result.functions[0].start_address == 0x1000
    assert result.functions[0].section == ".text"


def test_ghidra_addresses_at_the_preferred_base_are_unchanged() -> None:
    result = _parse(
        {
            "image_base": "0x400000",
            "functions": [{"name": "entry", "address": "0x401460", "size": 9}],
        },
        MINGW_EXE,
        "PE",
    )

    assert result.functions[0].start_address == 0x401460


def test_ghidra_functions_state_how_they_were_identified() -> None:
    def item(name: str, **flags: bool) -> dict[str, object]:
        return {"name": name, "address": "0x1000", "size": 4, **flags}

    result = _parse(
        {
            "functions": [
                item("named", import_stub=False, auto_detected=False),
                item("FUN_00001000", import_stub=False, auto_detected=True),
                item("puts", import_stub=True, auto_detected=True),
            ]
        },
        PIE_ELF,
        "ELF",
    )

    assert [entry.identification for entry in result.functions] == [
        "symbol_name",
        "tool_detected",
        "import_stub",
    ]
    assert [entry.imported for entry in result.functions] == [False, False, True]


@requires_ghidra
def test_real_ghidra_matches_disassembly_addresses_for_pie_elf() -> None:
    metadata = detect_binary_metadata(PIE_ELF, "ELF")
    ghidra, decompilation = GhidraRunner().analyze(PIE_ELF, str(uuid4()), metadata)
    addresses = {item.name: item.start_address for item in ghidra.functions}
    decoded = {
        instruction.address
        for instruction in CapstoneDisassembler().analyze(PIE_ELF, metadata).instructions
    }
    pseudocode = {item.name: item.pseudocode or "" for item in decompilation.functions}

    assert ghidra.status == "completed"
    assert addresses == {"add_numbers": 0x1000, "loop_sum": 0x1009, "twice": 0x1037}
    assert set(addresses.values()) <= decoded
    assert "param_2 + param_1" in pseudocode["add_numbers"]
    assert "* 3" in pseudocode["loop_sum"]


# --- H3: PE section padding -------------------------------------------------------
def test_pe_padding_after_virtual_size_is_not_disassembled() -> None:
    metadata = detect_binary_metadata(MINGW_EXE, "PE")
    text = next(item for item in metadata.sections if item.name == ".text")
    raw = MINGW_EXE.read_bytes()
    header = raw.index(b".text\0\0\0")
    virtual_size, _, raw_size = struct.unpack_from("<III", raw, header + 8)
    result = CapstoneDisassembler().analyze(MINGW_EXE, metadata)

    assert virtual_size < raw_size
    assert text.byte_size == virtual_size
    assert all(
        item.address < text.address + virtual_size for item in result.instructions
    )


# --- H4: limits ---------------------------------------------------------------------
def test_timeout_stops_child_processes_and_returns_promptly(tmp_path: Path) -> None:
    marker = tmp_path / "child_finished"
    child = tmp_path / "child.py"
    child.write_text(
        "import pathlib, sys, time\n"
        "time.sleep(6)\n"
        "pathlib.Path(sys.argv[1]).touch()\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        launcher = tmp_path / "launcher.bat"
        launcher.write_text(
            f'@echo off\r\n"{sys.executable}" "{child}" "{marker}"\r\n', encoding="utf-8"
        )
    else:
        launcher = tmp_path / "launcher.sh"
        launcher.write_text(
            f'#!/bin/sh\n"{sys.executable}" "{child}" "{marker}"\n', encoding="utf-8"
        )
        launcher.chmod(0o755)
    runner = GhidraRunner(GhidraConfig(headless_path=launcher, timeout_seconds=1))

    started = time.monotonic()
    status, _, _ = runner._run([str(launcher)], tmp_path)
    elapsed = time.monotonic() - started

    assert status == "timeout"
    assert elapsed < 5
    time.sleep(max(0.0, 7.5 - elapsed))
    assert not marker.exists()


def test_analysis_time_limit_keeps_the_functions_already_found() -> None:
    runner = GhidraRunner(GhidraConfig(headless_path=Path("unused")))
    ghidra, decompilation = runner._parse_output(
        {
            "analysis_timed_out": True,
            "functions": [
                {
                    "name": "entry",
                    "address": "0x1000",
                    "size": 9,
                    "decompilation_status": "completed",
                    "pseudocode": "int entry(void) { return 0; }",
                }
            ],
        },
        None,
        0,
    )

    assert ghidra.status == "partial"
    assert ghidra.error is not None
    assert ghidra.error.code == "ghidra_analysis_incomplete"
    assert len(decompilation.functions) == 1


def test_browser_waits_longer_than_the_largest_ghidra_limit() -> None:
    source = (FRONTEND / "js" / "api.js").read_text(encoding="utf-8")

    assert "const ANALYSIS_TIMEOUT_MS = 660_000;" in source


# --- M1: overall status -----------------------------------------------------------
def test_partial_component_makes_the_overall_status_partial() -> None:
    assert _overall_status(["completed", "completed"]) == "completed"
    assert _overall_status(["completed", "empty"]) == "completed"
    assert _overall_status(["completed", "partial"]) == "partial"
    assert _overall_status(["completed", "failed"]) == "partial"


class _StubGhidra:
    def analyze(self, *_: object) -> tuple[GhidraResult, DecompilationResult]:
        return (
            GhidraResult(
                available=True,
                status="completed",
                functions=[
                    FunctionRecord(
                        name="FUN_00001000",
                        start_address=0x1000,
                        classification="confirmed",
                        source="ghidra",
                    )
                ],
            ),
            DecompilationResult(status="completed"),
        )


def test_code_found_only_by_ghidra_is_not_called_complete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    sample_id = str(uuid4())
    shutil.copy(_sectionless_elf(tmp_path), tmp_path / f"{sample_id}.elf")
    manager = ReverseEngineeringManager(
        sample_resolver=AnalysisManager(),
        ghidra_runner=_StubGhidra(),  # type: ignore[arg-type]
    )

    report = manager.analyze(sample_id)

    assert report.disassembly.status == "empty"
    assert report.function_analysis.status == "completed"
    assert report.status == "partial"


def test_incomplete_module_lowers_only_findings_that_use_it() -> None:
    evaluation = evaluate_rules(
        {
            "results": {
                "imported_functions": {"status": "ok", "imports": [{"name": "strcpy"}]}
            }
        },
        {
            "decompilation": {
                "functions": [{"name": "main", "pseudocode": "{ strcpy(a, b); }"}]
            }
        },
        {
            "status": "completed",
            "protections": [
                {"name": "aslr", "status": "disabled", "evidence": ["flag not set"]}
            ],
        },
    )
    findings, _ = correlate_candidates(
        "sample",
        evaluation.candidates,
        degraded_sources=frozenset({"module_3_reverse_engineering"}),
    )
    confidence = {item.rule_id: item.confidence for item in findings}

    assert confidence["VI-PROTECT-ASLR"] == 85
    assert confidence["VI-API-UNSAFE-MEMORY"] == 45


# --- M2: ELF files without section headers ------------------------------------------
def test_sectionless_elf_uses_the_dynamic_program_header(tmp_path: Path) -> None:
    sample = _sectionless_elf(tmp_path)
    results = _protections(ELFProtectionAnalyzer().analyze(sample)[0])
    imports = ImportedFunctionsAnalyzer().analyze(sample, "ELF")

    assert results["relro"].status == "enabled"
    assert results["runpath"].status == "enabled"
    assert "/opt/lib" in " ".join(results["runpath"].evidence)
    assert results["rpath"].status == "not_present"
    assert [item["name"] for item in imports["imports"]] == ["imported_call"]
    assert imports["shared_libraries"] == ["libexample.so"]


# --- M3: ASLR without relocation data -------------------------------------------------
def test_aslr_flag_without_relocations_is_not_reported_as_enabled() -> None:
    result = _protections(
        PEProtectionAnalyzer().analyze(FIXTURES / "mg_dynbase.exe")[0]
    )["aslr"]

    assert result.status == "disabled"
    assert any("DYNAMIC_BASE is set" in item for item in result.evidence)
    assert any("RELOCS_STRIPPED is set" in item for item in result.evidence)


# --- M4: truncated PE -------------------------------------------------------------------
def test_truncated_pe_reports_missing_imports_and_keeps_available_code(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "truncated.exe"
    data = MINGW_EXE.read_bytes()
    sample.write_bytes(data[: len(data) // 2])
    imports = ImportedFunctionsAnalyzer().analyze(sample, "PE")
    disassembly = CapstoneDisassembler().analyze(
        sample, detect_binary_metadata(sample, "PE")
    )

    assert imports["status"] == "truncated"
    assert imports["missing_file_data"] is True
    assert disassembly.status == "partial"
    assert disassembly.instruction_count > 1_000


def test_complete_pe_imports_are_not_marked_incomplete() -> None:
    assert ImportedFunctionsAnalyzer().analyze(MINGW_EXE, "PE")["status"] == "ok"


# --- M5: string limit ---------------------------------------------------------------------
def test_ascii_strings_cannot_use_the_whole_string_limit(tmp_path: Path) -> None:
    sample = tmp_path / "strings.exe"
    narrow = b"".join(f"narrow{index:04d}\0".encode() for index in range(100))
    wide = b"".join(
        f"wide{index:04d}\0".encode("utf-16le") for index in range(5)
    )
    sample.write_bytes(narrow + b"\0" + wide)
    result = StringsAnalyzer(max_strings=40).analyze(sample, "PE")
    encodings = [item["encoding"] for item in result["strings"]]

    assert len(encodings) == 40
    assert encodings.count("UTF-16LE") == 5
    assert result["results_truncated"] is True


# --- M6, M7 and M8: finding rules ------------------------------------------------------------
def _writable_section(file_format: str) -> dict[str, object]:
    return {
        "file_format": file_format,
        "results": {
            "sections": {
                "status": "ok",
                "sections": [
                    {"name": ".text", "indicators": [{"code": "writable_executable"}]}
                ],
            }
        },
    }


@pytest.mark.parametrize(
    ("file_format", "rule_id", "wrong_word"),
    [("PE", "VI-PE-WX-SECTION", "ELF"), ("ELF", "VI-PROTECT-WX", "PE ")],
)
def test_writable_code_finding_names_the_right_format(
    file_format: str, rule_id: str, wrong_word: str
) -> None:
    rules = [
        item.rule for item in evaluate_rules(_writable_section(file_format), {}, {}).candidates
    ]

    assert [rule.rule_id for rule in rules] == [rule_id]
    assert wrong_word not in rules[0].title


def _imports(*names: str) -> dict[str, object]:
    return {
        "results": {
            "imported_functions": {
                "status": "ok",
                "imports": [{"name": name} for name in names],
            }
        }
    }


def test_function_is_not_evidence_for_a_call_to_itself() -> None:
    reverse = {
        "function_analysis": {
            "functions": [
                {"name": "strcpy", "imported": True, "identification": "import_stub"}
            ]
        },
        "decompilation": {
            "functions": [
                {"name": "strcpy", "pseudocode": "char * strcpy(char *a) { }"},
                {"name": "FUN_004014d7", "pseudocode": "void f(void) { strcpy(a, b); }"},
            ]
        },
    }
    evidence = evaluate_rules(_imports("strcpy"), reverse, {}).candidates[0].evidence

    assert [item.evidence_type for item in evidence] == [
        "imported_symbol",
        "pseudocode_call_reference",
    ]
    assert evidence[1].function_name == "FUN_004014d7"


@pytest.mark.parametrize(
    "name",
    ["__isoc99_scanf", "__isoc23_sscanf", "sscanf", "__strcpy_chk", "wcscpy", "lstrcpyA", "strncpy", "_mbscpy"],
)
def test_memory_api_variants_are_recognised(name: str) -> None:
    rules = [item.rule.rule_id for item in evaluate_rules(_imports(name), {}, {}).candidates]

    assert rules == ["VI-API-UNSAFE-MEMORY"]


@pytest.mark.parametrize(
    "name", ["execve", "_wsystem", "ShellExecuteExW", "CreateProcessAsUserW", "posix_spawn"]
)
def test_command_api_variants_are_recognised(name: str) -> None:
    rules = [item.rule.rule_id for item in evaluate_rules(_imports(name), {}, {}).candidates]

    assert rules == ["VI-API-COMMAND-EXEC"]


@pytest.mark.parametrize("name", ["puts", "__stack_chk_fail", "__printf_chk", "my_strcpy"])
def test_unrelated_names_raise_no_api_finding(name: str) -> None:
    assert evaluate_rules(_imports(name), {}, {}).candidates == []


# --- M9: failed assessment ------------------------------------------------------------------------
def test_failed_assessment_has_no_risk_to_display(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    sample_id = str(uuid4())
    shutil.copy(MINGW_EXE, tmp_path / f"{sample_id}.exe")
    manager = VulnerabilityIntelligenceManager(
        sample_resolver=AnalysisManager()
    )
    names = (
        "module_2_static_analysis",
        "module_3_reverse_engineering",
        "module_4_security_protections",
    )

    report = manager.analyze(sample_id, component_reports={name: None for name in names})

    assert report.status == "failed"
    assert assessed_risk(report) is None
    assert assessed_risk(None) is None


# --- H5: dashboard -------------------------------------------------------------------------------------
_DASHBOARD_CHECK = r"""
import { pathToFileURL } from "node:url";
const nodes = new Map();
function element(id) {
  if (nodes.has(id)) return nodes.get(id);
  const classes = new Set();
  const node = {
    id, children: [], listeners: {}, dataset: {}, style: {}, value: "", textContent: "",
    classList: {
      add: (...n) => n.forEach((x) => classes.add(x)),
      remove: (...n) => n.forEach((x) => classes.delete(x)),
      toggle: (n, on) => (on ? classes.add(n) : classes.delete(n)),
      contains: (n) => classes.has(n),
    },
    append(...c) { this.children.push(...c); },
    replaceChildren(...c) { this.children = c; },
    addEventListener(n, f) { this.listeners[n] = f; },
    setAttribute() {}, removeAttribute() {}, getAttribute: () => null,
    querySelector: () => null, querySelectorAll: () => [],
  };
  nodes.set(id, node);
  return node;
}
globalThis.window = globalThis;
globalThis.document = {
  getElementById: element,
  querySelector: () => null,
  querySelectorAll: () => [],
  createElement: (tag) => element(`${tag}-${nodes.size}`),
  createDocumentFragment: () => element(`fragment-${nodes.size}`),
};
globalThis.sessionStorage = { getItem: () => null, setItem() {} };
globalThis.fetch = async () => { throw new Error("offline"); };
await import(pathToFileURL(process.argv[2]).href);

const select = (id) => {
  element("sample-id").value = id;
  element("sample-form").listeners.submit({ preventDefault() {} });
};
const fill = () => {
  element("protections-results").replaceChildren("old result");
  element("protections-results").classList.remove("hidden");
  element("protections-state").textContent = "completed";
};
const report = () => [
  element("protections-results").children.length,
  element("protections-results").classList.contains("hidden"),
  element("protections-state").textContent,
];
select("11111111-1111-4111-8111-111111111111");
fill();
select("11111111-1111-4111-8111-111111111111");
const same = report();
select("22222222-2222-4222-8222-222222222222");
console.log(JSON.stringify({ same, changed: report() }));
process.exit(0);
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js is not installed")
def test_dashboard_clears_results_when_the_sample_changes(tmp_path: Path) -> None:
    shutil.copytree(FRONTEND / "js", tmp_path / "js")
    (tmp_path / "package.json").write_text('{"type": "module"}', encoding="utf-8")
    check = tmp_path / "check.js"
    check.write_text(_DASHBOARD_CHECK, encoding="utf-8")
    completed = subprocess.run(
        ["node", str(check), str(tmp_path / "js" / "dashboard.js")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["same"] == [1, False, "completed"]
    assert result["changed"] == [0, True, "Not run yet for the active sample."]
