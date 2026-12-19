"""Tests for PE and ELF section metadata extraction."""

from pathlib import Path
from typing import cast

import pytest

from app.static_analysis.analyzers.sections import SectionAnalyzer
from app.static_analysis.interfaces import FileFormat
from binary_fixtures import build_elf, build_pe


def write_sample(tmp_path: Path, content: bytes) -> Path:
    sample_path = tmp_path / "section-sample.bin"
    sample_path.write_bytes(content)
    return sample_path


def test_extracts_pe_section_metadata_and_informational_wx_indicator(
    tmp_path: Path,
) -> None:
    result = SectionAnalyzer().analyze(write_sample(tmp_path, build_pe()), "PE")

    assert result["status"] == "ok"
    sections = cast(list[dict[str, object]], result["sections"])
    assert sections[0] == {
        "name": ".rdata",
        "virtual_address": 0x1000,
        "virtual_size": 0x200,
        "raw_size": 0x200,
        "characteristics": 0xE0000040,
        "permissions": {"read": True, "write": True, "execute": True},
        "indicators": [
            {
                "code": "writable_executable",
                "severity": "informational",
                "message": (
                    "Section is writable and executable; this is an observation "
                    "and is not a malware or vulnerability finding."
                ),
            }
        ],
    }


def test_extracts_elf_section_metadata(tmp_path: Path) -> None:
    result = SectionAnalyzer().analyze(write_sample(tmp_path, build_elf()), "ELF")

    assert result["status"] == "ok"
    sections = cast(list[dict[str, object]], result["sections"])
    dynsym = next(section for section in sections if section["name"] == ".dynsym")
    assert dynsym["section_type"] == "SHT_DYNSYM"
    assert dynsym["address"] == 0
    assert dynsym["size"] == 48
    assert dynsym["flags"] == 0
    assert dynsym["permissions"] == {
        "read": None,
        "write": False,
        "execute": False,
    }
    assert dynsym["permissions_source"] == "section_flags"


@pytest.mark.parametrize(
    ("file_format", "content"),
    [
        ("PE", build_pe(with_import=False, with_sections=False)),
        ("ELF", build_elf(with_import=False, with_sections=False)),
    ],
)
def test_missing_section_tables_return_empty_result(
    tmp_path: Path, file_format: FileFormat, content: bytes
) -> None:
    result = SectionAnalyzer().analyze(write_sample(tmp_path, content), file_format)

    assert result["status"] == "empty"
    assert result["sections"] == []


@pytest.mark.parametrize(("file_format", "content"), [("PE", b"bad"), ("ELF", b"\x7fELF")])
def test_malformed_binaries_are_reported_safely(
    tmp_path: Path, file_format: FileFormat, content: bytes
) -> None:
    result = SectionAnalyzer().analyze(write_sample(tmp_path, content), file_format)

    assert result["status"] == "malformed"
    assert result["sections"] == []
