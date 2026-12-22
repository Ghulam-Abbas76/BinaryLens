"""Resolve a stored sample, hash it locally and look up its reputation."""

import logging

import httpx

from app.services import upload_service
from app.static_analysis.manager import (
    AnalysisInputTooLargeError,
    SampleStorageError,
    AnalysisManager,
)
from app.threat_intelligence import virustotal
from app.threat_intelligence.hashing import compute_hashes
from app.threat_intelligence.models import ThreatIntelReport

logger = logging.getLogger(__name__)


class ThreatIntelligenceManager:
    """Never executes the sample; reads its bytes and sends only a hash."""

    def __init__(self, transport: httpx.BaseTransport | None = None) -> None:
        self._resolver = AnalysisManager()
        self._transport = transport

    def analyze(self, sample_id: str) -> ThreatIntelReport:
        sample_path, file_format = self._resolver.resolve_sample(sample_id)
        try:
            if sample_path.stat().st_size > upload_service.MAX_UPLOAD_SIZE:
                raise AnalysisInputTooLargeError("Sample exceeds the supported analysis size.")
            hashes = compute_hashes(sample_path, file_format)
        except OSError as exc:
            logger.exception("Could not read stored sample for hashing.")
            raise SampleStorageError("Sample storage could not read the sample.") from exc
        return virustotal.lookup(sample_id, hashes, self._transport)
