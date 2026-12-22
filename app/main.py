"""FastAPI application entry point."""

from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.api.routes.analysis import router as analysis_router
from app.api.routes.health import router as health_router
from app.api.routes.reverse_engineering import router as reverse_engineering_router
from app.api.routes.reports import router as reports_router
from app.api.routes.security_protections import router as security_protections_router
from app.api.routes.threat_intelligence import router as threat_intelligence_router
from app.api.routes.upload import router as upload_router
from app.api.routes.vulnerability_intelligence import (
    router as vulnerability_intelligence_router,
)
from app.utils.logging_config import configure_logging

configure_logging()

app = FastAPI(
    title="BinaryLens",
    description="Automated Binary Analysis, Reverse Engineering and Vulnerability Intelligence Platform",
    version="0.1.0",
)

app.include_router(health_router)
app.include_router(upload_router)
app.include_router(analysis_router)
app.include_router(reverse_engineering_router)
app.include_router(reports_router)
app.include_router(security_protections_router)
app.include_router(vulnerability_intelligence_router)
app.include_router(threat_intelligence_router)

_FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"
app.mount("/", StaticFiles(directory=str(_FRONTEND_DIR), html=True), name="frontend")
