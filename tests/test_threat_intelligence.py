"""Tests for the VirusTotal hash lookup. A fake transport replaces the network."""

import hashlib
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.routes import threat_intelligence as route
from app.main import app
from app.services import upload_service
from app.threat_intelligence import virustotal
from app.threat_intelligence.hashing import compute_hashes
from app.threat_intelligence.manager import ThreatIntelligenceManager
from binary_fixtures import build_elf, build_pe

KEY = "test-key-not-real"
client = TestClient(app)


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch):
    virustotal.clear_cache()
    monkeypatch.delenv(virustotal.API_KEY_ENV, raising=False)
    yield
    virustotal.clear_cache()


@pytest.fixture
def samples_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    return tmp_path


def _store(samples_dir: Path, data: bytes, suffix: str = ".exe") -> str:
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}{suffix}").write_bytes(data)
    return sample_id


def _transport(handler):
    calls: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    return httpx.MockTransport(wrapped), calls


def _vt_body(malicious=0, suspicious=0, harmless=60, undetected=10, engines=None):
    results = {
        name: {"category": cat, "engine_name": name, "result": res}
        for name, cat, res in (engines or [])
    }
    return {"data": {"attributes": {
        "last_analysis_stats": {
            "malicious": malicious, "suspicious": suspicious, "harmless": harmless,
            "undetected": undetected, "timeout": 0, "type-unsupported": 3,
        },
        "last_analysis_results": results,
        "popular_threat_classification": {"suggested_threat_label": "trojan.test/demo"},
        "type_description": "Win32 EXE",
        "meaningful_name": "demo.exe",
        "first_submission_date": 1700000000,
        "last_analysis_date": 1700003600,
        "times_submitted": 7,
    }}}


def test_hashes_match_hashlib_and_pe_has_imphash(samples_dir: Path) -> None:
    data = build_pe()
    sample_id = _store(samples_dir, data)
    path, fmt = ThreatIntelligenceManager()._resolver.resolve_sample(sample_id)
    hashes = compute_hashes(path, fmt)
    assert hashes.sha256 == hashlib.sha256(data).hexdigest()
    assert hashes.md5 == hashlib.md5(data).hexdigest()
    assert hashes.sha1 == hashlib.sha1(data).hexdigest()
    assert hashes.imphash is not None


def test_elf_has_no_imphash(samples_dir: Path) -> None:
    sample_id = _store(samples_dir, build_elf(), ".elf")
    path, fmt = ThreatIntelligenceManager()._resolver.resolve_sample(sample_id)
    assert compute_hashes(path, fmt).imphash is None


def test_without_key_makes_no_request_and_still_returns_hashes(samples_dir: Path) -> None:
    transport, calls = _transport(lambda r: httpx.Response(500))
    report = ThreatIntelligenceManager(transport).analyze(_store(samples_dir, build_pe()))
    assert calls == []
    assert report.status == "not_configured" and report.verdict == "unavailable"
    assert report.permalink.endswith(report.hashes.sha256)


def test_unknown_hash_is_unknown_not_safe(samples_dir: Path, monkeypatch) -> None:
    monkeypatch.setenv(virustotal.API_KEY_ENV, KEY)
    transport, _ = _transport(lambda r: httpx.Response(404, json={"error": {"code": "NotFoundError"}}))
    report = ThreatIntelligenceManager(transport).analyze(_store(samples_dir, build_pe()))
    assert (report.status, report.verdict) == ("not_found", "unknown")
    assert "safe" in " ".join(report.notes).lower()


def test_detected_sends_only_hash_with_get_and_key(samples_dir: Path, monkeypatch) -> None:
    monkeypatch.setenv(virustotal.API_KEY_ENV, KEY)
    body = _vt_body(malicious=2, suspicious=1, engines=[
        ("Zeta", "malicious", "Trojan.Z"), ("Alpha", "malicious", "Trojan.A"),
        ("Mid", "suspicious", "Heur.M"), ("Fine", "undetected", None),
    ])
    transport, calls = _transport(lambda r: httpx.Response(200, json=body))
    data = build_pe()
    report = ThreatIntelligenceManager(transport).analyze(_store(samples_dir, data))
    assert len(calls) == 1
    request = calls[0]
    assert request.method == "GET" and not request.content
    assert request.url.path == f"/api/v3/files/{hashlib.sha256(data).hexdigest()}"
    assert request.headers["x-apikey"] == KEY
    assert report.status == "completed" and report.verdict == "detected"
    assert report.engines_total == 73
    assert [e.engine for e in report.flagged_engines] == ["Alpha", "Zeta", "Mid"]
    assert report.threat_label == "trojan.test/demo"
    assert report.first_submission == "2023-11-14 22:13 UTC"
    assert any("false alarm" in n for n in report.notes)


def test_clean_result_says_not_proof_of_safety(samples_dir: Path, monkeypatch) -> None:
    monkeypatch.setenv(virustotal.API_KEY_ENV, KEY)
    transport, _ = _transport(lambda r: httpx.Response(200, json=_vt_body()))
    report = ThreatIntelligenceManager(transport).analyze(_store(samples_dir, build_pe()))
    assert report.verdict == "no_detections" and report.flagged_engines == []
    assert any("does not prove" in n for n in report.notes)


@pytest.mark.parametrize("code,status", [(401, "failed"), (403, "failed"), (429, "rate_limited"), (503, "failed")])
def test_error_codes_become_unavailable(samples_dir: Path, monkeypatch, code, status) -> None:
    monkeypatch.setenv(virustotal.API_KEY_ENV, KEY)
    transport, _ = _transport(lambda r: httpx.Response(code))
    report = ThreatIntelligenceManager(transport).analyze(_store(samples_dir, build_pe()))
    assert (report.status, report.verdict) == (status, "unavailable")


def test_network_failure_and_garbage_response_do_not_crash(samples_dir: Path, monkeypatch) -> None:
    monkeypatch.setenv(virustotal.API_KEY_ENV, KEY)
    sample_id = _store(samples_dir, build_pe())

    def boom(request):
        raise httpx.ConnectError("offline")

    transport, _ = _transport(boom)
    assert ThreatIntelligenceManager(transport).analyze(sample_id).status == "failed"
    transport, _ = _transport(lambda r: httpx.Response(200, text="not json"))
    assert ThreatIntelligenceManager(transport).analyze(sample_id).status == "failed"
    transport, _ = _transport(lambda r: httpx.Response(200, json={"data": {}}))
    assert ThreatIntelligenceManager(transport).analyze(sample_id).status == "failed"


def test_repeat_lookup_uses_cache(samples_dir: Path, monkeypatch) -> None:
    monkeypatch.setenv(virustotal.API_KEY_ENV, KEY)
    transport, calls = _transport(lambda r: httpx.Response(200, json=_vt_body()))
    manager = ThreatIntelligenceManager(transport)
    sample_id = _store(samples_dir, build_pe())
    manager.analyze(sample_id)
    manager.analyze(sample_id)
    assert len(calls) == 1


def test_route_validates_ids_and_never_leaks_key(samples_dir: Path, monkeypatch) -> None:
    monkeypatch.setenv(virustotal.API_KEY_ENV, KEY)
    assert client.post("/samples/not-a-uuid/threat-intelligence").status_code == 400
    assert client.post(f"/samples/{uuid4()}/threat-intelligence").status_code == 404
    transport, _ = _transport(lambda r: httpx.Response(200, json=_vt_body(malicious=5)))
    monkeypatch.setattr(route, "threat_intelligence_manager", ThreatIntelligenceManager(transport))
    response = client.post(f"/samples/{_store(samples_dir, build_pe())}/threat-intelligence")
    assert response.status_code == 200
    assert response.json()["verdict"] == "detected"
    assert KEY not in response.text


def test_route_without_key_reports_not_configured(samples_dir: Path) -> None:
    response = client.post(f"/samples/{_store(samples_dir, build_pe())}/threat-intelligence")
    assert response.status_code == 200 and response.json()["status"] == "not_configured"
