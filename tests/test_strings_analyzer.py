"""Tests for bounded PE and ELF strings extraction."""

from pathlib import Path
from typing import Literal, TypedDict, cast

import pytest

from app.services.upload_service import MAX_UPLOAD_SIZE
from app.static_analysis.analyzers.strings import (
    SampleTooLargeError,
    StringsAnalyzer,
    StringsExtractionError,
    UnsupportedStringFormatError,
)
from app.static_analysis.interfaces import FileFormat


class StringObservation(TypedDict):
    text: str
    offset: int
    encoding: Literal["ASCII", "UTF-16LE"]
    length: int
    truncated: bool


class StringsResult(TypedDict):
    strings: list[StringObservation]
    count: int
    minimum_length: int
    max_strings: int
    results_truncated: bool
    truncated_string_count: int


def write_sample(tmp_path: Path, content: bytes) -> Path:
    """Write synthetic bytes for a strings analyzer test."""
    sample_path = tmp_path / "synthetic.bin"
    sample_path.write_bytes(content)
    return sample_path


def extract(
    sample_path: Path, file_format: FileFormat, analyzer: StringsAnalyzer | None = None
) -> StringsResult:
    """Run the analyzer and expose its documented structured result to tests."""
    strings_analyzer = analyzer or StringsAnalyzer()
    return cast(StringsResult, strings_analyzer.analyze(sample_path, file_format))


@pytest.mark.parametrize("file_format", ["PE", "ELF"])
def test_extracts_printable_ascii_with_offset(
    tmp_path: Path, file_format: FileFormat
) -> None:
    sample_path = write_sample(tmp_path, b"\x00BinaryLens sample\x00")

    result = extract(sample_path, file_format)

    assert result["count"] == 1
    assert result["strings"] == [
        {
            "text": "BinaryLens sample",
            "offset": 1,
            "encoding": "ASCII",
            "length": 17,
            "truncated": False,
        }
    ]


def test_extracts_printable_utf16le_with_offset(tmp_path: Path) -> None:
    text = "Windows wide string"
    sample_path = write_sample(tmp_path, b"\x00\x00" + text.encode("utf-16le"))

    result = extract(sample_path, "PE")

    assert result["count"] == 1
    assert result["strings"] == [
        {
            "text": text,
            "offset": 2,
            "encoding": "UTF-16LE",
            "length": len(text),
            "truncated": False,
        }
    ]


def test_minimum_length_is_configurable(tmp_path: Path) -> None:
    sample_path = write_sample(tmp_path, b"abc\x00four\x00five!")

    result = extract(sample_path, "ELF", StringsAnalyzer(min_length=5))

    assert [item["text"] for item in result["strings"]] == ["five!"]


def test_extracts_string_across_streaming_chunk_boundary(tmp_path: Path) -> None:
    text = b"crosses chunk boundary"
    offset = 64 * 1024 - 2
    sample_path = write_sample(tmp_path, b"\x00" * offset + text)

    result = extract(sample_path, "PE")

    assert result["strings"][0]["text"] == text.decode("ascii")
    assert result["strings"][0]["offset"] == offset


def test_empty_file_returns_no_strings(tmp_path: Path) -> None:
    sample_path = write_sample(tmp_path, b"")

    result = extract(sample_path, "ELF")

    assert result["count"] == 0
    assert result["strings"] == []
    assert result["results_truncated"] is False


def test_file_without_printable_strings_returns_empty_result(
    tmp_path: Path,
) -> None:
    sample_path = write_sample(tmp_path, bytes(range(32)) * 4)

    result = extract(sample_path, "PE")

    assert result["count"] == 0
    assert result["strings"] == []


def test_duplicate_text_is_reported_once_with_first_offset(
    tmp_path: Path,
) -> None:
    text = b"duplicate observation"
    sample_path = write_sample(tmp_path, text + b"\x00" + text)

    result = extract(sample_path, "ELF")

    assert result["count"] == 1
    assert result["strings"][0]["text"] == text.decode("ascii")
    assert result["strings"][0]["offset"] == 0


def test_maximum_string_count_is_enforced(tmp_path: Path) -> None:
    sample_path = write_sample(tmp_path, b"first\x00second\x00third")

    result = extract(sample_path, "PE", StringsAnalyzer(max_strings=2))

    assert result["count"] == 2
    assert [item["text"] for item in result["strings"]] == ["first", "second"]
    assert result["results_truncated"] is True


def test_long_string_text_is_bounded_and_original_length_is_retained(
    tmp_path: Path,
) -> None:
    sample_path = write_sample(tmp_path, b"x" * 24)

    result = extract(sample_path, "ELF", StringsAnalyzer(max_string_length=8))

    assert result["strings"] == [
        {
            "text": "x" * 8,
            "offset": 0,
            "encoding": "ASCII",
            "length": 24,
            "truncated": True,
        }
    ]
    assert result["truncated_string_count"] == 1


def test_malformed_binary_data_is_handled_as_unclassified_bytes(
    tmp_path: Path,
) -> None:
    sample_path = write_sample(tmp_path, b"\xff\x00MZ\xff\x7fELF")

    result = extract(sample_path, "PE")

    assert result["count"] == 0
    assert result["strings"] == []


def test_unsupported_format_is_rejected(tmp_path: Path) -> None:
    sample_path = write_sample(tmp_path, b"some printable text")

    with pytest.raises(UnsupportedStringFormatError):
        StringsAnalyzer().analyze(sample_path, cast(FileFormat, "Mach-O"))


def test_sample_size_limit_is_enforced_before_scanning(tmp_path: Path) -> None:
    sample_path = tmp_path / "oversized.bin"
    with sample_path.open("wb") as sample_file:
        sample_file.truncate(MAX_UPLOAD_SIZE + 1)

    with pytest.raises(SampleTooLargeError):
        StringsAnalyzer().analyze(sample_path, "ELF")


def test_missing_sample_raises_a_clear_extraction_error(tmp_path: Path) -> None:
    with pytest.raises(StringsExtractionError, match="Could not read"):
        StringsAnalyzer().analyze(tmp_path / "missing.bin", "PE")
