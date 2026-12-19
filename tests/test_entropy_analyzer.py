"""Tests for section-level Shannon entropy calculations."""

import struct
from pathlib import Path
from typing import cast

import pytest

from app.static_analysis.analyzers import entropy
from app.static_analysis.analyzers.entropy import (
    EntropyAnalyzer,
    calculate_shannon_entropy,
)
from app.static_analysis.interfaces import FileFormat
from binary_fixtures import build_elf, build_pe


def write_sample(tmp_path: Path, content: bytes) -> Path:
    sample_path = tmp_path / "entropy-sample.bin"
    sample_path.write_bytes(content)
    return sample_path


def test_empty_data_has_zero_entropy() -> None:
    assert calculate_shannon_entropy(b"") == 0.0


def test_repeated_byte_data_has_zero_entropy() -> None:
    assert calculate_shannon_entropy(b"\x00" * 2048) == 0.0


def test_uniform_byte_values_reach_eight_bits_per_byte() -> None:
    assert calculate_shannon_entropy(bytes(range(256)) * 4) == 8.0


def test_reports_section_names_sizes_and_entropy_scale(tmp_path: Path) -> None:
    result = EntropyAnalyzer().analyze(
        write_sample(tmp_path, build_pe(with_import=False)), "PE"
    )

    assert result["status"] == "ok"
    assert result["scale"] == "0-8 bits per byte"
    sections = cast(list[dict[str, object]], result["sections"])
    section_name = sections[0]["name"]
    byte_count = sections[0]["analyzed_bytes"]
    entropy_score = sections[0]["entropy_bits_per_byte"]
    assert section_name == ".rdata"
    assert byte_count == 0x200
    assert isinstance(entropy_score, float)
    assert 0.0 <= entropy_score <= 8.0


def test_elf_sections_report_different_byte_counts(tmp_path: Path) -> None:
    result = EntropyAnalyzer().analyze(
        write_sample(tmp_path, build_elf()), "ELF"
    )

    sections = cast(list[dict[str, object]], result["sections"])
    sizes: dict[str, int] = {}
    for section in sections:
        section_name = section["name"]
        analyzed_bytes = section["analyzed_bytes"]
        assert isinstance(section_name, str)
        assert isinstance(analyzed_bytes, int)
        sizes[section_name] = analyzed_bytes
    assert sizes[".dynsym"] == 48
    assert sizes[".rela.dyn"] == 24
    for section in sections:
        score = section["entropy_bits_per_byte"]
        assert score is None or (
            isinstance(score, float) and 0.0 <= score <= 8.0
        )


def test_total_section_data_budget_marks_results_partial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(entropy, "_MAX_TOTAL_ANALYZED_BYTES", 16)
    result = EntropyAnalyzer().analyze(
        write_sample(tmp_path, build_pe(with_import=False)), "PE"
    )

    assert result["status"] == "truncated"
    assert result["results_truncated"] is True
    sections = cast(list[dict[str, object]], result["sections"])
    assert sections[0]["status"] == "partial"
    assert sections[0]["analyzed_bytes"] == 16
    assert sections[0]["truncated"] is True


def test_truncated_pe_section_data_is_reported_as_failed(tmp_path: Path) -> None:
    content = bytearray(build_pe(with_import=False))
    struct.pack_into("<I", content, 0x178 + 16, 0x400)

    result = EntropyAnalyzer().analyze(write_sample(tmp_path, bytes(content)), "PE")

    assert result["status"] == "malformed"
    sections = cast(list[dict[str, object]], result["sections"])
    assert sections[0]["status"] == "failed"
    error = sections[0]["error"]
    assert isinstance(error, dict)
    assert error["code"] == "malformed_section_data"


def test_truncated_elf_section_data_is_reported_as_failed(tmp_path: Path) -> None:
    content = bytearray(build_elf())
    section_header_offset = struct.unpack_from("<Q", content, 40)[0]
    dynstr_header_offset = section_header_offset + 2 * 64
    struct.pack_into("<Q", content, dynstr_header_offset + 32, len(content) + 32)

    result = EntropyAnalyzer().analyze(write_sample(tmp_path, bytes(content)), "ELF")

    assert result["status"] in ("partial", "malformed")
    sections = cast(list[dict[str, object]], result["sections"])
    dynstr = next(section for section in sections if section["name"] == ".dynstr")
    assert dynstr["status"] == "failed"


@pytest.mark.parametrize(("file_format", "content"), [("PE", b"bad"), ("ELF", b"\x7fELF")])
def test_malformed_binary_headers_return_malformed_status(
    tmp_path: Path, file_format: FileFormat, content: bytes
) -> None:
    result = EntropyAnalyzer().analyze(write_sample(tmp_path, content), file_format)

    assert result["status"] == "malformed"
    assert result["sections"] == []
