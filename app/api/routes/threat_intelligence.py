"""API endpoint for hash-based reputation lookups (VirusTotal)."""

import logging

from fastapi import APIRouter, HTTPException

from app.static_analysis.manager import (
    AnalysisInputTooLargeError,
    InvalidSampleIDError,
    SampleNotFoundError,
    SampleStorageError,
)
from app.threat_intelligence.manager import ThreatIntelligenceManager
from app.threat_intelligence.models import ThreatIntelReport

router = APIRouter()
threat_intelligence_manager = ThreatIntelligenceManager()
logger = logging.getLogger(__name__)


@router.post(
    "/samples/{sample_id}/threat-intelligence",
    response_model=ThreatIntelReport,
    summary="Look up a stored sample's hash on VirusTotal",
    description=(
        "Computes MD5, SHA-1 and SHA-256 locally and, when VIRUSTOTAL_API_KEY is "
        "set, asks VirusTotal about the SHA-256. The file is never uploaded or "
        "executed. An unknown hash or zero detections is not proof of safety."
    ),
    responses={
        400: {"description": "Invalid sample ID."},
        404: {"description": "Sample not found."},
        413: {"description": "Sample exceeds the analysis size limit."},
        500: {"description": "Sample storage or unexpected error."},
    },
    tags=["threat-intelligence"],
)
def lookup_threat_intelligence(sample_id: str) -> ThreatIntelReport:
    """Return the reputation of an uploaded sample UUID."""
    try:
        return threat_intelligence_manager.analyze(sample_id)
    except InvalidSampleIDError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except SampleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AnalysisInputTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except SampleStorageError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Unexpected threat-intelligence failure for sample %s.", sample_id)
        raise HTTPException(
            status_code=500, detail="Threat-intelligence lookup could not be completed."
        ) from exc
