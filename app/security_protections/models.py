"""Structured models for binary security-protection observations."""

from typing import Literal

from pydantic import BaseModel, Field

ProtectionStatus = Literal[
    "enabled",
    "disabled",
    "partial",
    "not_applicable",
    "not_present",
    "unknown",
]
ProtectionFileFormat = Literal["PE", "ELF", "unknown"]
ProtectionAnalysisStatus = Literal["completed", "partial", "failed", "unsupported"]


def _new_evidence() -> list[str]:
    return []


def _new_limitations() -> list[str]:
    return []


def _new_protections() -> list["ProtectionResult"]:
    return []


def _new_issues() -> list["ProtectionIssue"]:
    return []


class ProtectionResult(BaseModel):
    """Evidence-backed status of one binary hardening mechanism."""

    name: str
    file_format: Literal["PE", "ELF"]
    status: ProtectionStatus
    evidence: list[str] = Field(default_factory=_new_evidence)
    explanation: str
    security_significance: str
    limitations: list[str] = Field(default_factory=_new_limitations)
    error_code: str | None = None


class ProtectionIssue(BaseModel):
    """Safe, user-facing message describing a parsing or check limitation."""

    code: str
    message: str


class ProtectionSummary(BaseModel):
    """Counts of results by protection status."""

    enabled: int = 0
    disabled: int = 0
    partial: int = 0
    not_applicable: int = 0
    not_present: int = 0
    unknown: int = 0


class SecurityProtectionReport(BaseModel):
    """Aggregated security-protection observations for one stored sample."""

    sample_id: str
    file_format: ProtectionFileFormat
    status: ProtectionAnalysisStatus
    summary: ProtectionSummary
    protections: list[ProtectionResult] = Field(default_factory=_new_protections)
    errors: list[ProtectionIssue] = Field(default_factory=_new_issues)
