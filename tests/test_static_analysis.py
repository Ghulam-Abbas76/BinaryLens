"""Tests for static analysis architecture and sample resolution."""

from pathlib import Path
from typing import Protocol, TypedDict, cast
from uuid import uuid4

from httpx import Response
import pytest
from fastapi.testclient import TestClient

from app.api.routes.analysis import analysis_manager
from app.main import app
from app.services import upload_service
from app.static_analysis.interfaces import FileFormat
from app.static_analysis.analyzers.imported_functions import (
    ImportedFunctionsAnalyzer,
)
from app.static_analysis.manager import (
    AnalysisManager,
    InvalidSampleIDError,
    SampleNotFoundError,
)
from app.static_analysis.interfaces import AnalyzerNotImplementedError
from binary_fixtures import build_pe

class _TestClient(Protocol):
    def post(self, url: str) -> Response: ...


client = cast(_TestClient, TestClient(app))


class StringObservationPayload(TypedDict):
    text: str


class StringsPayload(TypedDict):
    status: str
    strings: list[StringObservationPayload]


class ImportedFunctionsPayload(TypedDict):
    status: str


class SectionsPayload(TypedDict):
    status: str
    sections: list[dict[str, object]]


class EntropyPayload(TypedDict):
    status: str
    sections: list[dict[str, object]]


class AnalysisResultsPayload(TypedDict):
    strings: StringsPayload
    imported_functions: ImportedFunctionsPayload
    sections: SectionsPayload
    entropy: EntropyPayload


class AnalysisResponsePayload(TypedDict):
    sample_id: str
    file_format: str
    status: str
    results: AnalysisResultsPayload
    unimplemented_analyzers: list[str]


@pytest.fixture
def samples_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    return tmp_path


def test_analysis_endpoint_rejects_invalid_sample_id() -> None:
    response = client.post("/samples/not-a-uuid/analysis")

    assert response.status_code == 400
    assert response.json()["detail"] == "Sample ID must be a UUID."


def test_sample_resolver_rejects_path_traversal_id() -> None:
    with pytest.raises(InvalidSampleIDError):
        analysis_manager.resolve_sample(r"..\..\outside")


def test_sample_resolver_rejects_resolved_path_outside_storage(
    samples_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample_id = str(uuid4())
    outside_sample = samples_dir.parent / f"{uuid4()}.exe"
    outside_sample.write_bytes(build_pe())
    stored_candidate = samples_dir / f"{sample_id}.exe"
    original_resolve = Path.resolve

    def resolve_with_external_target(path: Path, strict: bool = False) -> Path:
        if path == stored_candidate:
            return outside_sample
        return original_resolve(path, strict=strict)

    monkeypatch.setattr(Path, "resolve", resolve_with_external_target)
    with pytest.raises(SampleNotFoundError):
        analysis_manager.resolve_sample(sample_id)


def test_analysis_endpoint_returns_not_found_for_unknown_sample() -> None:
    response = client.post(f"/samples/{uuid4()}/analysis")

    assert response.status_code == 404
    assert response.json()["detail"] == "Sample was not found."


def test_analysis_endpoint_rejects_oversized_stored_sample(
    samples_dir: Path,
) -> None:
    sample_id = str(uuid4())
    sample_path = samples_dir / f"{sample_id}.exe"
    with sample_path.open("wb") as sample_file:
        sample_file.truncate(upload_service.MAX_UPLOAD_SIZE + 1)

    response = client.post(f"/samples/{sample_id}/analysis")

    assert response.status_code == 413
    assert response.json()["detail"] == "Sample exceeds the supported analysis size."


def test_analysis_endpoint_returns_all_analyzer_results(
    samples_dir: Path,
) -> None:
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}.exe").write_bytes(build_pe())

    response = client.post(f"/samples/{sample_id}/analysis")

    assert response.status_code == 200
    result = cast(AnalysisResponsePayload, response.json())
    assert result["sample_id"] == sample_id
    assert result["file_format"] == "PE"
    assert result["status"] == "completed"
    assert result["results"]["strings"]["status"] == "ok"
    assert result["results"]["imported_functions"]["status"] == "ok"
    assert result["results"]["sections"]["status"] == "ok"
    assert result["results"]["entropy"]["status"] == "ok"
    assert result["unimplemented_analyzers"] == []


def test_analysis_manager_builds_structured_report(
    samples_dir: Path,
) -> None:
    sample_id = str(uuid4())
    stored_sample_path = samples_dir / f"{sample_id}.elf"
    stored_sample_path.write_bytes(b"synthetic ELF fixture")

    class ExampleAnalyzer:
        name = "example"

        def analyze(
            self, sample_path: Path, file_format: FileFormat
        ) -> dict[str, object]:
            assert sample_path == stored_sample_path
            assert file_format == "ELF"
            return {"ready": True}

    manager = AnalysisManager(analyzers=(ExampleAnalyzer(),))
    report = manager.analyze(sample_id)

    assert report.sample_id == sample_id
    assert report.file_format == "ELF"
    assert report.status == "completed"
    assert report.results == {"example": {"ready": True, "status": "ok"}}


def test_imported_functions_analyzer_returns_malformed_for_invalid_pe(
    samples_dir: Path,
) -> None:
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}.sys").write_bytes(b"synthetic PE fixture")
    manager = AnalysisManager(analyzers=(ImportedFunctionsAnalyzer(),))

    report = manager.analyze(sample_id)

    assert report.results["imported_functions"]["status"] == "failed"
    assert report.results["imported_functions"]["parser_status"] == "malformed"


def test_analyzer_failure_does_not_prevent_other_results(
    samples_dir: Path,
) -> None:
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}.elf").write_bytes(build_pe())

    class BrokenAnalyzer:
        name = "broken"

        def analyze(
            self, sample_path: Path, file_format: FileFormat
        ) -> dict[str, object]:
            raise RuntimeError(f"failed while reading {sample_path} as {file_format}")

    class WorkingAnalyzer:
        name = "working"

        def analyze(
            self, sample_path: Path, file_format: FileFormat
        ) -> dict[str, object]:
            assert sample_path.is_file()
            assert file_format == "ELF"
            return {"value": "available"}

    report = AnalysisManager(
        analyzers=(BrokenAnalyzer(), WorkingAnalyzer())
    ).analyze(sample_id)

    assert report.status == "partial"
    assert report.results["broken"] == {
        "status": "failed",
        "error": {
            "code": "analysis_failed",
            "message": "Analyzer could not process the sample.",
        },
    }
    assert report.results["working"] == {
        "value": "available",
        "status": "ok",
    }
    assert str(samples_dir) not in str(report.model_dump())


def test_not_implemented_analyzer_is_reported_as_unsupported(
    samples_dir: Path,
) -> None:
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}.elf").write_bytes(build_pe())

    class UnavailableAnalyzer:
        name = "unavailable"

        def analyze(
            self, sample_path: Path, file_format: FileFormat
        ) -> dict[str, object]:
            assert sample_path.is_file()
            assert file_format == "ELF"
            raise AnalyzerNotImplementedError()

    report = AnalysisManager(analyzers=(UnavailableAnalyzer(),)).analyze(sample_id)

    assert report.status == "failed"
    assert report.results["unavailable"]["status"] == "unsupported"
    assert report.unimplemented_analyzers == ["unavailable"]


def test_unexpected_api_error_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_analysis(sample_id: str) -> None:
        assert sample_id
        raise RuntimeError("internal path: D:\\private\\sample")

    monkeypatch.setattr(analysis_manager, "analyze", fail_analysis)
    response = client.post(f"/samples/{uuid4()}/analysis")

    assert response.status_code == 500
    assert response.json()["detail"] == "Analysis request could not be completed."
    assert "private" not in response.text
