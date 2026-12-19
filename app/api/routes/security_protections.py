"""API endpoint for binary security-protection analysis."""

import logging

from fastapi import APIRouter, HTTPException

from app.security_protections.manager import SecurityProtectionManager
from app.security_protections.models import SecurityProtectionReport
from app.static_analysis.manager import (
    AnalysisInputTooLargeError,
    InvalidSampleIDError,
    SampleNotFoundError,
    SampleStorageError,
)

router = APIRouter()
security_protection_manager = SecurityProtectionManager()
logger = logging.getLogger(__name__)


@router.post(
    "/samples/{sample_id}/security-protections",
    response_model=SecurityProtectionReport,
    summary="Assess hardening protections in a stored PE or ELF sample",
    description=(
        "Inspect PE and ELF metadata for security-hardening indicators. Results "
        "include evidence and limitations; binaries are never executed, and a "
        "protection result is not a determination of exploitability."
    ),
    responses={
        400: {"description": "Invalid sample ID."},
        404: {"description": "Sample not found."},
        413: {"description": "Sample exceeds the analysis size limit."},
        500: {"description": "Sample storage or unexpected analysis error."},
    },
    tags=["security-protections"],
)
def analyze_security_protections(sample_id: str) -> SecurityProtectionReport:
    """Return bounded protection observations for an uploaded sample UUID."""
    try:
        return security_protection_manager.analyze(sample_id)
    except InvalidSampleIDError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except SampleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except AnalysisInputTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except SampleStorageError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception(
            "Unexpected security-protection request failure for sample %s.",
            sample_id,
        )
        raise HTTPException(
            status_code=500,
            detail="Security-protection analysis could not be completed.",
        ) from exc
