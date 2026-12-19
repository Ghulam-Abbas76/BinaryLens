"""API endpoint for static analysis of previously uploaded samples."""

import logging

from fastapi import APIRouter, HTTPException

from app.static_analysis.manager import (
    AnalysisExecutionError,
    AnalysisInputTooLargeError,
    AnalysisManager,
    AnalysisNotImplementedError,
    InvalidSampleIDError,
    SampleNotFoundError,
    SampleStorageError,
    UnsupportedAnalysisFormatError,
)
from app.static_analysis.models import AnalysisReport

router = APIRouter()
analysis_manager = AnalysisManager()
logger = logging.getLogger(__name__)


@router.post(
    "/samples/{sample_id}/analysis",
    response_model=AnalysisReport,
    summary="Analyze a stored PE or ELF sample",
    description=(
        "Run strings, imported-functions, section, and entropy analysis on a sample "
        "identified by its canonical upload UUID. Samples are never executed. "
        "Individual analyzer results include their own status and safe error details."
    ),
    responses={
        400: {"description": "Invalid sample ID."},
        404: {"description": "Sample not found."},
        413: {"description": "Sample exceeds analyzer size limit."},
        500: {"description": "Sample storage or unexpected analysis error."},
        501: {"description": "No analysis modules are available."},
    },
    tags=["static-analysis"],
)
def analyze_sample(sample_id: str) -> AnalysisReport:
    """Request static analysis for a sample stored by the upload module."""
    try:
        return analysis_manager.analyze(sample_id)
    except InvalidSampleIDError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except SampleNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except SampleStorageError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except AnalysisInputTooLargeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except UnsupportedAnalysisFormatError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AnalysisExecutionError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except AnalysisNotImplementedError as exc:
        raise HTTPException(
            status_code=501,
            detail={
                "code": "analysis_not_implemented",
                "message": str(exc),
            },
        ) from exc
    except Exception as exc:
        logger.exception(
            "Unexpected static analysis request failure for sample %s.", sample_id
        )
        raise HTTPException(
            status_code=500,
            detail="Analysis request could not be completed.",
        ) from exc
