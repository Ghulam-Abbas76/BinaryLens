"""Extract bounded printable ASCII and UTF-16LE string observations."""

import hashlib
import re
from pathlib import Path
from re import Pattern

from app.services.upload_service import MAX_UPLOAD_SIZE
from app.static_analysis.interfaces import FileFormat

_ASCII_RUN = re.compile(rb"[\x20-\x7e]+")
_UTF16LE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00)+")
_CHUNK_SIZE = 64 * 1024
_MAX_RESULT_COUNT = 10_000
_MAX_STRING_LENGTH = 4_096
_MAX_RESULT_CHARACTERS = 5_000_000
# Share of the result limit kept for UTF-16 text when ASCII text alone would fill it.
_UTF16_RESERVED_SHARE = 4


class StringsExtractionError(RuntimeError):
    """Raised when a sample cannot safely be read for strings extraction."""


class UnsupportedStringFormatError(StringsExtractionError):
    """Raised when strings extraction is requested for an unsupported format."""


class SampleTooLargeError(StringsExtractionError):
    """Raised when a stored sample exceeds the upload module's size limit."""


class _StringCollector:
    """Deduplicate records and enforce aggregate result-memory limits."""

    def __init__(
        self, min_length: int, max_strings: int, max_string_length: int
    ) -> None:
        self.min_length = min_length
        self.max_strings = max_strings
        self.max_string_length = max_string_length
        self.results: list[dict[str, object]] = []
        self.seen: set[tuple[str, str, int, str]] = set()

    def add(
        self,
        text: str,
        offset: int,
        encoding: str,
        length: int,
        content_digest: str,
    ) -> bool:
        """Store a unique qualifying observation, returning false at the cap."""
        if length < self.min_length:
            return True

        key = (encoding, text, length, content_digest)
        if key in self.seen:
            return True
        if len(self.results) >= self.max_strings:
            return False

        self.seen.add(key)
        is_truncated = length > self.max_string_length
        self.results.append(
            {
                "text": text,
                "offset": offset,
                "encoding": encoding,
                "length": length,
                "truncated": is_truncated,
            }
        )
        return True


class StringsAnalyzer:
    """Extract unique printable string observations without executing a sample."""

    name = "strings"

    def __init__(
        self,
        min_length: int = 4,
        max_strings: int = 4_000,
        max_string_length: int = 1_024,
    ) -> None:
        """Configure string thresholds and bounded result sizes."""
        if not 1 <= min_length <= _MAX_STRING_LENGTH:
            raise ValueError(f"min_length must be between 1 and {_MAX_STRING_LENGTH}.")
        if not 1 <= max_strings <= _MAX_RESULT_COUNT:
            raise ValueError(f"max_strings must be between 1 and {_MAX_RESULT_COUNT}.")
        if not 1 <= max_string_length <= _MAX_STRING_LENGTH:
            raise ValueError(
                f"max_string_length must be between 1 and {_MAX_STRING_LENGTH}."
            )
        if max_strings * max_string_length > _MAX_RESULT_CHARACTERS:
            raise ValueError("Configured string limits exceed the memory budget.")

        self.min_length = min_length
        self.max_strings = max_strings
        self.max_string_length = max_string_length

    def analyze(self, sample_path: Path, file_format: FileFormat) -> dict[str, object]:
        """Return printable strings and offsets for a stored PE or ELF sample."""
        if file_format not in ("PE", "ELF"):
            raise UnsupportedStringFormatError(
                f"Unsupported file format for strings extraction: {file_format}."
            )

        try:
            file_size = sample_path.stat().st_size
        except OSError as exc:
            raise StringsExtractionError("Could not read the stored sample.") from exc
        if file_size > MAX_UPLOAD_SIZE:
            raise SampleTooLargeError("Stored sample exceeds the 25 MB size limit.")

        ascii_strings = _StringCollector(
            self.min_length, self.max_strings, self.max_string_length
        )
        wide_strings = _StringCollector(
            self.min_length, self.max_strings, self.max_string_length
        )
        try:
            ascii_limited = self._scan_runs(
                sample_path, file_size, _ASCII_RUN, "ASCII", 1, ascii_strings
            )
            wide_limited = self._scan_runs(
                sample_path, file_size, _UTF16LE_RUN, "UTF-16LE", 2, wide_strings
            )
        except OSError as exc:
            raise StringsExtractionError("Could not read the stored sample.") from exc

        # Neither encoding may use up the whole limit while the other has results.
        wide_quota = max(
            self.max_strings // _UTF16_RESERVED_SHARE,
            self.max_strings - len(ascii_strings.results),
        )
        wide_results = wide_strings.results[:wide_quota]
        ascii_results = ascii_strings.results[: self.max_strings - len(wide_results)]
        results = ascii_results + wide_results
        omitted = len(ascii_strings.results) + len(wide_strings.results) - len(results)

        return {
            "strings": results,
            "count": len(results),
            "minimum_length": self.min_length,
            "max_strings": self.max_strings,
            "results_truncated": ascii_limited or wide_limited or omitted > 0,
            "truncated_string_count": sum(
                item["truncated"] is True for item in results
            ),
        }

    def _scan_runs(
        self,
        sample_path: Path,
        file_size: int,
        pattern: Pattern[bytes],
        encoding: str,
        unit_width: int,
        collector: _StringCollector,
    ) -> bool:
        """Stream runs for one encoding, keeping only bounded text prefixes."""
        run_start: int | None = None
        run_length = 0
        run_prefix = bytearray()
        run_digest = hashlib.sha256()
        stream_offset = 0
        remaining_bytes = file_size
        read_size = _CHUNK_SIZE - (_CHUNK_SIZE % unit_width)
        text_encoding = "ascii" if encoding == "ASCII" else "utf-16le"

        def finish_run() -> bool:
            nonlocal run_start, run_length, run_prefix, run_digest
            if run_start is not None:
                stored = collector.add(
                    text=bytes(run_prefix).decode(text_encoding),
                    offset=run_start,
                    encoding=encoding,
                    length=run_length,
                    content_digest=run_digest.hexdigest(),
                )
                if not stored:
                    return False
            run_start = None
            run_length = 0
            run_prefix = bytearray()
            run_digest = hashlib.sha256()
            return True

        with sample_path.open("rb") as sample:
            while remaining_bytes:
                chunk = sample.read(min(read_size, remaining_bytes))
                if not chunk:
                    break

                chunk_offset = stream_offset
                stream_offset += len(chunk)
                remaining_bytes -= len(chunk)
                had_matches = False
                last_match_ended_chunk = False

                for match in pattern.finditer(chunk):
                    had_matches = True
                    last_match_ended_chunk = match.end() == len(chunk)
                    if run_start is not None and match.start() != 0:
                        if not finish_run():
                            return True
                    if run_start is None:
                        run_start = chunk_offset + match.start()

                    matched_bytes = match.group()
                    run_length += len(matched_bytes) // unit_width
                    run_digest.update(matched_bytes)
                    prefix_budget = (
                        self.max_string_length * unit_width - len(run_prefix)
                    )
                    if prefix_budget > 0:
                        run_prefix.extend(matched_bytes[:prefix_budget])

                    if match.end() != len(chunk) and not finish_run():
                        return True

                if run_start is not None and (
                    not had_matches or not last_match_ended_chunk
                ):
                    if not finish_run():
                        return True

        return not finish_run()
