"""Structured response models for static analysis reports."""

from typing import Literal

from pydantic import BaseModel, Field

from app.static_analysis.interfaces import FileFormat


class AnalysisReport(BaseModel):
    """Aggregated static analysis result for one stored sample."""

    sample_id: str
    file_format: FileFormat
    status: Literal["completed", "partial", "failed"]
    results: dict[str, dict[str, object]] = Field(default_factory=dict)
    unimplemented_analyzers: list[str] = Field(default_factory=list)
