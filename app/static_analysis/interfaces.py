"""Shared types and contracts for static analysis components."""

from pathlib import Path
from typing import Literal, Protocol

FileFormat = Literal["PE", "ELF"]


class AnalyzerNotImplementedError(NotImplementedError):
    """Raised when a scaffold analyzer has not gained implementation yet."""


class Analyzer(Protocol):
    """Contract implemented by each independent static analyzer."""

    name: str

    def analyze(self, sample_path: Path, file_format: FileFormat) -> dict[str, object]:
        """Return JSON-compatible findings without executing the sample."""
        ...
