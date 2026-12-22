"""Structured models for hash-based reputation lookups."""

from typing import Literal

from pydantic import BaseModel, Field

ThreatStatus = Literal[
    "completed", "not_configured", "not_found", "rate_limited", "failed"
]
ThreatVerdict = Literal[
    "detected", "suspicious", "no_detections", "unknown", "unavailable"
]


def _new_notes() -> list[str]:
    return []


def _new_engines() -> list["FlaggedEngine"]:
    return []


class FileHashes(BaseModel):
    """Digests computed locally from the stored file bytes."""

    md5: str
    sha1: str
    sha256: str
    imphash: str | None = None


class DetectionStats(BaseModel):
    """How the antivirus engines voted on the last VirusTotal scan."""

    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    timeout: int = 0
    unsupported: int = 0


class FlaggedEngine(BaseModel):
    """One engine that called the file malicious or suspicious."""

    engine: str
    category: Literal["malicious", "suspicious"]
    result: str | None = None


class ThreatIntelReport(BaseModel):
    """Reputation of one stored sample. A missing report is never a safe verdict."""

    sample_id: str
    source: str = "VirusTotal"
    status: ThreatStatus
    verdict: ThreatVerdict
    summary: str
    hashes: FileHashes
    stats: DetectionStats | None = None
    engines_total: int = 0
    flagged_engines: list[FlaggedEngine] = Field(default_factory=_new_engines)
    threat_label: str | None = None
    file_type: str | None = None
    meaningful_name: str | None = None
    first_submission: str | None = None
    last_analysis: str | None = None
    times_submitted: int | None = None
    permalink: str
    notes: list[str] = Field(default_factory=_new_notes)
