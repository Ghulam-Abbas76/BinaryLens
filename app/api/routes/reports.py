"""PDF security-report download endpoint."""

import logging

from fastapi import APIRouter, HTTPException, Response, status

from app.services.report_generation.manager import (
    ReportGenerationError,
    ReportGenerationManager,
)
from app.static_analysis.manager import (
    AnalysisInputTooLargeError,
    InvalidSampleIDError,
    SampleNotFoundError,
    SampleStorageError,
)

router = APIRouter()
report_manager = ReportGenerationManager()
logger = logging.getLogger(__name__)


@router.get(
    "/samples/{sample_id}/report",
    response_class=Response,
    summary="Generate and download a static security assessment PDF",
    description=(
        "Resolve an uploaded sample using its canonical UUID, collect the existing "
        "Module 2–5 results, and return a bounded PDF report. The sample is never "
        "executed and arbitrary filesystem paths are not accepted."
    ),
    responses={
        200: {
            "description": "Generated PDF security assessment report.",
            "content": {"application/pdf": {}},
        },
        400: {"description": "Invalid sample UUID."},
        404: {"description": "Sample not found."},
        413: {"description": "Sample exceeds the supported analysis size."},
        500: {"description": "Report generation failed."},
    },
    tags=["reports"],
)
def download_security_report(sample_id: str) -> Response:
    """Generate a PDF in memory for a sample addressed only by upload UUID."""
    try:
        generated = report_manager.generate(sample_id)
    except InvalidSampleIDError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except SampleNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except AnalysisInputTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except (SampleStorageError, ReportGenerationError) as exc:
        logger.exception("Could not generate security report for sample %s.", sample_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The security report could not be generated.",
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected report request failure for sample %s.", sample_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The security report could not be generated.",
        ) from exc

    filename = f"BinaryLens_Security_Report_{sample_id}.pdf"
    return Response(
        content=generated.content,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Report-ID": generated.report_id,
            "Cache-Control": "no-store",
        },
    )
