"""Tests for frontend static serving and untrusted-data rendering safeguards."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"


def test_dashboard_and_assets_are_served_by_fastapi() -> None:
    page = client.get("/")
    stylesheet = client.get("/css/dashboard.css")
    api_client = client.get("/js/api.js")
    dashboard = client.get("/js/dashboard.js")

    assert page.status_code == 200
    assert "Analysis overview" in page.text
    assert 'id="file-input"' in page.text
    assert stylesheet.status_code == 200
    assert "prefers-reduced-motion" in stylesheet.text
    assert api_client.status_code == 200
    assert "vulnerability-intelligence" in api_client.text
    assert "downloadReport" in api_client.text
    assert "/report" in api_client.text
    assert dashboard.status_code == 200
    assert "textContent" in dashboard.text
    assert 'id="report-button"' in page.text
    assert "MODULE 7" in page.text


def test_frontend_does_not_use_unsafe_html_or_script_evaluation() -> None:
    dashboard = (FRONTEND_DIR / "js" / "dashboard.js").read_text(encoding="utf-8")

    for script in (FRONTEND_DIR / "js").glob("*.js"):
        source = script.read_text(encoding="utf-8")
        for unsafe in (".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function("):
            assert unsafe not in source, f"{script.name} uses {unsafe}"
    assert "download security report" in dashboard.lower()


def test_existing_api_routes_remain_registered() -> None:
    paths = set(app.openapi()["paths"])

    assert "/health" in paths
    assert "/upload" in paths
    assert "/samples/{sample_id}/analysis" in paths
    assert "/samples/{sample_id}/reverse-engineering" in paths
    assert "/samples/{sample_id}/security-protections" in paths
    assert "/samples/{sample_id}/vulnerability-intelligence" in paths
    assert "/samples/{sample_id}/report" in paths
