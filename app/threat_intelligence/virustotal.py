"""VirusTotal v3 hash lookup.

Only the SHA-256 digest is sent. The file itself is never uploaded, because
anything uploaded to VirusTotal can be seen by its customers. The API key is
read from the VIRUSTOTAL_API_KEY environment variable, is never returned to the
browser and is never written to logs.
"""

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from app.threat_intelligence.models import (
    DetectionStats,
    FileHashes,
    FlaggedEngine,
    ThreatIntelReport,
)

logger = logging.getLogger(__name__)

API_KEY_ENV = "VIRUSTOTAL_API_KEY"
_API_URL = "https://www.virustotal.com/api/v3/files/"
_GUI_URL = "https://www.virustotal.com/gui/file/"
_TIMEOUT_SECONDS = 15.0
_CACHE_SECONDS = 600
_MAX_ENGINES = 25
_MAX_TEXT = 200

_cache: dict[str, tuple[float, ThreatIntelReport]] = {}
_cache_lock = threading.Lock()


def clear_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _text(value: Any) -> str | None:
    return value[:_MAX_TEXT] if isinstance(value, str) and value else None


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _date(value: Any) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        try:
            return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        except (OverflowError, OSError, ValueError):
            return None
    return None


def lookup(
    sample_id: str,
    hashes: FileHashes,
    transport: httpx.BaseTransport | None = None,
) -> ThreatIntelReport:
    """Ask VirusTotal what it knows about this hash. Never raises."""
    permalink = _GUI_URL + hashes.sha256
    api_key = os.environ.get(API_KEY_ENV, "").strip()
    if not api_key:
        return _report(
            sample_id, hashes, permalink, "not_configured", "unavailable",
            "VirusTotal is not set up. No lookup was made.",
            notes=[
                f"Set the {API_KEY_ENV} environment variable to a free VirusTotal key "
                "and restart BinaryLens.",
                "You can still search this SHA-256 on the VirusTotal website yourself.",
            ],
        )

    now = time.monotonic()
    with _cache_lock:
        cached = _cache.get(hashes.sha256)
        if cached and now - cached[0] < _CACHE_SECONDS:
            return cached[1].model_copy(update={"sample_id": sample_id})

    try:
        with httpx.Client(timeout=_TIMEOUT_SECONDS, transport=transport) as client:
            response = client.get(
                _API_URL + hashes.sha256,
                headers={"x-apikey": api_key, "accept": "application/json"},
            )
    except httpx.HTTPError:
        logger.warning("VirusTotal could not be reached.")
        return _report(
            sample_id, hashes, permalink, "failed", "unavailable",
            "VirusTotal could not be reached. Check your internet connection.",
        )

    code = response.status_code
    if code == 404:
        result = _report(
            sample_id, hashes, permalink, "not_found", "unknown",
            "VirusTotal has never seen a file with this hash.",
            notes=[
                "Unknown does not mean safe. New, rare or private files are often not in the database.",
                "BinaryLens did not upload the file. Uploading shares it with security vendors.",
            ],
        )
    elif code in (401, 403):
        return _report(
            sample_id, hashes, permalink, "failed", "unavailable",
            "VirusTotal rejected the API key. Check that it is correct.",
        )
    elif code == 429:
        return _report(
            sample_id, hashes, permalink, "rate_limited", "unavailable",
            "VirusTotal limit reached. The free plan allows 4 lookups a minute and 500 a day. Try again later.",
        )
    elif code != 200:
        logger.warning("VirusTotal returned HTTP %s.", code)
        return _report(
            sample_id, hashes, permalink, "failed", "unavailable",
            f"VirusTotal answered with an unexpected error (HTTP {code}).",
        )
    else:
        try:
            result = _parse(sample_id, hashes, permalink, response.json())
        except (ValueError, KeyError, TypeError, AttributeError):
            logger.warning("VirusTotal returned an unreadable response.")
            return _report(
                sample_id, hashes, permalink, "failed", "unavailable",
                "VirusTotal returned an answer that BinaryLens could not read.",
            )

    with _cache_lock:
        _cache[hashes.sha256] = (now, result)
    return result


def _parse(sample_id: str, hashes: FileHashes, permalink: str, body: Any) -> ThreatIntelReport:
    attributes = body["data"]["attributes"]
    raw_stats = attributes.get("last_analysis_stats") or {}
    stats = DetectionStats(
        malicious=_count(raw_stats.get("malicious")),
        suspicious=_count(raw_stats.get("suspicious")),
        harmless=_count(raw_stats.get("harmless")),
        undetected=_count(raw_stats.get("undetected")),
        timeout=_count(raw_stats.get("timeout")) + _count(raw_stats.get("confirmed-timeout")),
        unsupported=_count(raw_stats.get("type-unsupported")),
    )
    total = stats.malicious + stats.suspicious + stats.harmless + stats.undetected

    flagged: list[FlaggedEngine] = []
    results = attributes.get("last_analysis_results") or {}
    if isinstance(results, dict):
        for name, entry in results.items():
            if not isinstance(entry, dict) or entry.get("category") not in ("malicious", "suspicious"):
                continue
            flagged.append(FlaggedEngine(
                engine=_text(entry.get("engine_name") or name) or "unknown",
                category=entry["category"],
                result=_text(entry.get("result")),
            ))
        flagged.sort(key=lambda item: (item.category != "malicious", item.engine.lower()))

    classification = attributes.get("popular_threat_classification")
    label = _text(classification.get("suggested_threat_label")) if isinstance(classification, dict) else None

    notes: list[str] = []
    if stats.malicious >= 1:
        verdict = "detected"
        summary = f"{stats.malicious} of {total} engines flag this file as malicious."
        if stats.malicious <= 3:
            notes.append("A very low number of detections is often a false alarm. Check the engine names and results below.")
    elif stats.suspicious >= 1:
        verdict = "suspicious"
        summary = f"{stats.suspicious} of {total} engines call this file suspicious. None call it malicious."
    else:
        verdict = "no_detections"
        summary = f"None of {total} engines flagged this file."
        notes.append("No detections does not prove a file is safe. New malware is often missed at first.")
    if total == 0:
        verdict = "unknown"
        summary = "VirusTotal knows this file but has no completed scan results yet."
    notes.append("The result describes the file's reputation. It is not a BinaryLens finding.")

    return _report(
        sample_id, hashes, permalink, "completed", verdict, summary,
        stats=stats, engines_total=total, flagged=flagged[:_MAX_ENGINES],
        threat_label=label,
        file_type=_text(attributes.get("type_description")),
        meaningful_name=_text(attributes.get("meaningful_name")),
        first_submission=_date(attributes.get("first_submission_date")),
        last_analysis=_date(attributes.get("last_analysis_date")),
        times_submitted=_count(attributes.get("times_submitted")) or None,
        notes=notes,
    )


def _report(
    sample_id: str, hashes: FileHashes, permalink: str, status: str, verdict: str,
    summary: str, *, stats: DetectionStats | None = None, engines_total: int = 0,
    flagged: list[FlaggedEngine] | None = None, notes: list[str] | None = None,
    threat_label: str | None = None, file_type: str | None = None,
    meaningful_name: str | None = None, first_submission: str | None = None,
    last_analysis: str | None = None, times_submitted: int | None = None,
) -> ThreatIntelReport:
    return ThreatIntelReport(
        sample_id=sample_id, status=status, verdict=verdict, summary=summary,  # type: ignore[arg-type]
        hashes=hashes, stats=stats, engines_total=engines_total,
        flagged_engines=flagged or [], threat_label=threat_label, file_type=file_type,
        meaningful_name=meaningful_name, first_submission=first_submission,
        last_analysis=last_analysis, times_submitted=times_submitted,
        permalink=permalink, notes=notes or [],
    )
