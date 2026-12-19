"""API endpoint for reverse engineering a stored PE or ELF sample."""

import logging

from fastapi import APIRouter, HTTPException

from app.reverse_engineering.manager import ReverseEngineeringManager
from app.reverse_engineering.models import ReverseEngineeringReport
from app.static_analysis.manager import (
    AnalysisInputTooLargeError,
    InvalidSampleIDError,
    SampleNotFoundError,
    SampleStorageError,
)

router = APIRouter()
reverse_engineering_manager = ReverseEngineeringManager()
logger = logging.getLogger(__name__)


@router.post(
    "/samples/{sample_id}/reverse-engineering",
    response_model=ReverseEngineeringReport,
    summary="Reverse engineer a stored PE or ELF sample",
    description=(
        "Perform bounded x86/x86-64 disassembly and function metadata analysis. "
        "When configured, Ghidra Headless Analyzer adds static function analysis "
        "and approximate C-like pseudocode. The uploaded sample is never executed."
    ),
    responses={
        400: {"description": "Invalid sample ID."},
        404: {"description": "Sample not found."},
        413: {"description": "Sample exceeds the analysis size limit."},
        500: {"description": "Sample storage or unexpected analysis error."},
    },
    tags=["reverse-engineering"],
)
def reverse_engineer_sample(sample_id: str) -> ReverseEngineeringReport:
    """Request bounded reverse engineering for an uploaded sample UUID."""
    try:
        return reverse_engineering_manager.analyze(sample_id)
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
            "Unexpected reverse-engineering request failure for sample %s.",
            sample_id,
        )
        raise HTTPException(
            status_code=500,
            detail="Reverse-engineering request could not be completed.",
        ) from exc
