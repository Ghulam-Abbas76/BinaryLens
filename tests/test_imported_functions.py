"""Tests for bounded PE and ELF imported-symbol extraction."""

from pathlib import Path
from typing import cast

import pytest

from app.static_analysis.analyzers import imported_functions
from app.static_analysis.analyzers.imported_functions import (
    ImportedFunctionsAnalysisError,
    ImportedFunctionsAnalyzer,
    UnsupportedImportedFunctionsFormatError,
)
from app.static_analysis.interfaces import FileFormat
from binary_fixtures import build_elf, build_pe


def write_sample(tmp_path: Path, content: bytes) -> Path:
    sample_path = tmp_path / "synthetic.bin"
    sample_path.write_bytes(content)
    return sample_path


def test_extracts_pe_import_name_library_and_address(tmp_path: Path) -> None:
    result = ImportedFunctionsAnalyzer().analyze(
        write_sample(tmp_path, build_pe()), "PE"
    )

    assert result["status"] == "ok"
    assert result["imports"] == [
        {
            "file_format": "PE",
            "name": "CreateFileW",
            "library": "KERNEL32.dll",
            "ordinal": None,
            "metadata": {
                "table": "normal",
                "import_address": 0x401050,
                "hint": 0,
            },
        }
    ]


def test_returns_no_imports_for_pe_without_import_table(tmp_path: Path) -> None:
    result = ImportedFunctionsAnalyzer().analyze(
        write_sample(tmp_path, build_pe(with_import=False)), "PE"
    )

    assert result["status"] == "no_imports"
    assert result["imports"] == []


def test_extracts_elf_undefined_dynamic_symbol_and_relocation(
    tmp_path: Path,
) -> None:
    result = ImportedFunctionsAnalyzer().analyze(
        write_sample(tmp_path, build_elf()), "ELF"
    )

    assert result["status"] == "ok"
    assert result["shared_libraries"] == ["libc.so.6"]
    imports = result["imports"]
    assert isinstance(imports, list)
    assert imports == [
        {
            "file_format": "ELF",
            "name": "puts",
            "library": None,
            "ordinal": None,
            "metadata": {
                "binding": "STB_GLOBAL",
                "type": "STT_FUNC",
                "value": 0,
                "size": 0,
                "relocations": [
                    {"section": ".rela.dyn", "offset": 0x4000, "type": 7}
                ],
            },
        }
    ]


def test_returns_no_imports_for_elf_without_undefined_dynamic_symbols(
    tmp_path: Path,
) -> None:
    result = ImportedFunctionsAnalyzer().analyze(
        write_sample(tmp_path, build_elf(with_import=False)), "ELF"
    )

    assert result["status"] == "no_imports"
    assert result["imports"] == []
    assert result["shared_libraries"] == ["libc.so.6"]


@pytest.mark.parametrize(
    ("file_format", "content"), [("PE", b"bad PE"), ("ELF", b"\x7fELF")]
)
def test_malformed_binaries_return_structured_status(
    tmp_path: Path, file_format: FileFormat, content: bytes
) -> None:
    result = ImportedFunctionsAnalyzer().analyze(
        write_sample(tmp_path, content), file_format
    )

    assert result["status"] == "malformed"
    assert result["imports"] == []


def test_unsupported_format_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(UnsupportedImportedFunctionsFormatError):
        ImportedFunctionsAnalyzer().analyze(
            write_sample(tmp_path, b"arbitrary"), cast(FileFormat, "Mach-O")
        )


def test_unexpected_pe_parser_error_is_surfaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_parser(*args: object, **kwargs: object) -> None:
        raise RuntimeError("unexpected parser failure")

    monkeypatch.setattr(imported_functions.pefile, "PE", fail_parser)

    with pytest.raises(ImportedFunctionsAnalysisError, match="PE import parsing failed"):
        ImportedFunctionsAnalyzer().analyze(
            write_sample(tmp_path, build_pe()), "PE"
        )
