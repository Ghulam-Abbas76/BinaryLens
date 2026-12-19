"""Tests for PE/ELF protection analysis using synthetic benign fixtures."""

import struct
from pathlib import Path
from typing import Protocol, cast
from uuid import uuid4

from httpx import Response
import pytest
from fastapi.testclient import TestClient

from app.api.routes.security_protections import security_protection_manager
from app.main import app
from app.security_protections.elf import ELFProtectionAnalyzer
from app.security_protections.manager import SecurityProtectionManager
from app.security_protections.pe import PEProtectionAnalyzer
from app.services import upload_service
from binary_fixtures import build_elf, build_pe


class _TestClient(Protocol):
    def get(self, url: str) -> Response: ...

    def post(self, url: str) -> Response: ...


client = cast(_TestClient, TestClient(app))


@pytest.fixture
def samples_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    return tmp_path


def _pe_sample(
    *,
    machine_type: int = 0x014C,
    dll_characteristics: int = 0,
    guard_flags: int | None = None,
    security_cookie: bool = False,
    safe_seh: bool = False,
) -> bytes:
    """Set selected optional-header and load-config fields in a synthetic PE."""
    data = bytearray(build_pe(with_import=False, machine_type=machine_type))
    optional_offset = 0x98
    is_64_bit = machine_type in (0x8664, 0xAA64)
    magic = 0x020B if is_64_bit else 0x010B
    struct.pack_into("<H", data, optional_offset, magic)
    struct.pack_into("<H", data, optional_offset + 70, dll_characteristics)
    if guard_flags is None and not security_cookie and not safe_seh:
        return bytes(data)

    directory_offset = optional_offset + (112 if is_64_bit else 96)
    struct.pack_into(
        "<II",
        data,
        directory_offset + 10 * 8,
        0x1100,
        148 if is_64_bit else 96,
    )
    load_config_offset = 0x300
    config_size = 148 if is_64_bit else 96
    struct.pack_into("<I", data, load_config_offset, config_size)
    if is_64_bit:
        if security_cookie:
            struct.pack_into("<Q", data, load_config_offset + 88, 0x140001500)
        if safe_seh:
            struct.pack_into("<QQ", data, load_config_offset + 96, 0x140001600, 1)
        if guard_flags is not None:
            struct.pack_into("<I", data, load_config_offset + 144, guard_flags)
    else:
        if security_cookie:
            struct.pack_into("<I", data, load_config_offset + 60, 0x401500)
        if safe_seh:
            struct.pack_into("<II", data, load_config_offset + 64, 0x401600, 1)
        if guard_flags is not None:
            struct.pack_into("<I", data, load_config_offset + 88, guard_flags)
    return bytes(data)


def _elf_sample(
    *,
    file_type: int = 3,
    entrypoint: int = 0x1000,
    interpreter: bool = True,
    stack_header: bool = True,
    executable_stack: bool = False,
    relro: bool = False,
    bind_now: bool = False,
    bind_now_kind: str = "flags",
    canary: bool = False,
    rpath: str | None = None,
    runpath: str | None = None,
    writable_executable_segment: bool = False,
) -> bytes:
    """Build a synthetic ELF64 with configurable program/dynamic metadata."""
    data = bytearray(build_elf(with_import=False, executable=True))
    struct.pack_into("<H", data, 16, file_type)
    struct.pack_into("<Q", data, 24, entrypoint)

    section_header_offset = struct.unpack_from("<Q", data, 40)[0]
    dynstr_header = section_header_offset + 2 * 64
    dynsym_header = section_header_offset + 3 * 64
    dynamic_header = section_header_offset + 5 * 64

    dynstr_offset = struct.unpack_from("<Q", data, dynstr_header + 24)[0]
    dynstr_size = struct.unpack_from("<Q", data, dynstr_header + 32)[0]
    dynstr = bytearray(data[dynstr_offset : dynstr_offset + dynstr_size])
    dynamic_entries = [(1, 1)]
    if rpath is not None:
        path_offset = len(dynstr)
        dynstr.extend(rpath.encode("utf-8") + b"\0")
        dynamic_entries.append((15, path_offset))
    if runpath is not None:
        path_offset = len(dynstr)
        dynstr.extend(runpath.encode("utf-8") + b"\0")
        dynamic_entries.append((29, path_offset))
    if bind_now:
        now_entries = {
            "bind_now": (24, 0),
            "flags": (30, 0x8),
            "flags_1": (0x6FFFFFFB, 0x1),
        }
        dynamic_entries.append(now_entries[bind_now_kind])
    dynamic_entries.append((0, 0))

    new_dynstr_offset = len(data)
    data.extend(dynstr)
    struct.pack_into("<Q", data, dynstr_header + 24, new_dynstr_offset)
    struct.pack_into("<Q", data, dynstr_header + 32, len(dynstr))

    dynsym_offset = struct.unpack_from("<Q", data, dynsym_header + 24)[0]
    dynsym_size = struct.unpack_from("<Q", data, dynsym_header + 32)[0]
    dynsym = bytearray(data[dynsym_offset : dynsym_offset + dynsym_size])
    if canary:
        canary_name_offset = len(dynstr)
        dynstr.extend(b"__stack_chk_fail\0")
        symbol = struct.pack(
            "<IBBHQQ", canary_name_offset, 0x12, 0, 0, 0, 0
        )
        dynsym.extend(symbol)
        new_dynstr_offset = len(data)
        data.extend(dynstr)
        struct.pack_into("<Q", data, dynstr_header + 24, new_dynstr_offset)
        struct.pack_into("<Q", data, dynstr_header + 32, len(dynstr))

    new_dynsym_offset = len(data)
    data.extend(dynsym)
    struct.pack_into("<Q", data, dynsym_header + 24, new_dynsym_offset)
    struct.pack_into("<Q", data, dynsym_header + 32, len(dynsym))

    dynamic = b"".join(struct.pack("<qQ", tag, value) for tag, value in dynamic_entries)
    new_dynamic_offset = len(data)
    data.extend(dynamic)
    struct.pack_into("<Q", data, dynamic_header + 24, new_dynamic_offset)
    struct.pack_into("<Q", data, dynamic_header + 32, len(dynamic))

    program_headers: list[tuple[int, int, int, int, int, int, int, int]] = []
    load_flags = 0x7 if writable_executable_segment else 0x5
    program_headers.append(
        (1, load_flags, 0, 0, 0, len(data), len(data), 0x1000)
    )
    interpreter_offset = len(data)
    if interpreter:
        interpreter_bytes = b"/lib64/ld-linux-x86-64.so.2\0"
        data.extend(interpreter_bytes)
        program_headers.append(
            (
                3,
                0x4,
                interpreter_offset,
                0,
                0,
                len(interpreter_bytes),
                len(interpreter_bytes),
                1,
            )
        )
    if stack_header:
        stack_flags = 0x7 if executable_stack else 0x6
        program_headers.append((0x6474E551, stack_flags, 0, 0, 0, 0, 0, 16))
    if relro:
        program_headers.append((0x6474E552, 0x4, 0x100, 0x100, 0x100, 0x80, 0x80, 1))

    program_header_offset = len(data)
    for header in program_headers:
        data.extend(struct.pack("<IIQQQQQQ", *header))
    struct.pack_into("<Q", data, 32, program_header_offset)
    struct.pack_into("<H", data, 54, 56)
    struct.pack_into("<H", data, 56, len(program_headers))
    return bytes(data)


def _protection_map(payload: object) -> dict[str, dict[str, object]]:
    if not isinstance(payload, dict):
        return {}
    response = cast(dict[str, object], payload)
    raw_protections = response.get("protections")
    if not isinstance(raw_protections, list):
        return {}
    items = cast(list[object], raw_protections)
    result_map: dict[str, dict[str, object]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        protection = cast(dict[str, object], item)
        name = protection.get("name")
        if isinstance(name, str):
            result_map[name] = protection
    return result_map


def _status(protections: dict[str, dict[str, object]], name: str) -> str:
    value = protections[name].get("status")
    assert isinstance(value, str)
    return value


def _text(
    protections: dict[str, dict[str, object]], name: str, field_name: str
) -> str:
    value = protections[name].get(field_name)
    assert isinstance(value, str)
    return value


def _string_list(
    protections: dict[str, dict[str, object]], name: str, field_name: str
) -> list[str]:
    value = protections[name].get(field_name)
    assert isinstance(value, list)
    items = cast(list[object], value)
    return [item for item in items if isinstance(item, str)]


def _store_sample(samples_dir: Path, suffix: str, content: bytes) -> str:
    sample_id = str(uuid4())
    (samples_dir / f"{sample_id}{suffix}").write_bytes(content)
    return sample_id


def test_pe_reports_enabled_hardening_and_evidence(samples_dir: Path) -> None:
    sample_id = _store_sample(
        samples_dir,
        ".exe",
        _pe_sample(
            dll_characteristics=0x40 | 0x100 | 0x4000,
            guard_flags=0x100 | 0x400,
            security_cookie=True,
            safe_seh=True,
        ),
    )

    response = client.post(f"/samples/{sample_id}/security-protections")

    assert response.status_code == 200
    result = response.json()
    protections = _protection_map(result)
    assert result["file_format"] == "PE"
    assert result["status"] == "completed"
    assert _status(protections, "aslr") == "enabled"
    assert _status(protections, "dep_nx") == "enabled"
    assert _status(protections, "cfg") == "enabled"
    assert _status(protections, "safeseh") == "enabled"
    assert _status(protections, "stack_cookies") == "partial"
    assert _status(protections, "high_entropy_va") == "not_applicable"
    assert "SecurityCookie" in _string_list(
        protections, "stack_cookies", "evidence"
    )[0]


def test_pe_disabled_flags_and_absent_load_config_are_not_overstated(
    samples_dir: Path,
) -> None:
    sample_id = _store_sample(samples_dir, ".exe", _pe_sample())

    report = SecurityProtectionManager().analyze(sample_id)
    protections = _protection_map(report.model_dump())

    assert report.status == "completed"
    assert _status(protections, "aslr") == "disabled"
    assert _status(protections, "dep_nx") == "disabled"
    assert _status(protections, "cfg") == "not_present"
    assert _status(protections, "safeseh") == "not_present"
    assert _status(protections, "stack_cookies") == "not_present"


def test_pe_cfg_partial_metadata_and_64_bit_applicability(
    samples_dir: Path,
) -> None:
    partial_id = _store_sample(
        samples_dir,
        ".exe",
        _pe_sample(
            dll_characteristics=0x4000,
            guard_flags=0x100,
        ),
    )
    x64_id = _store_sample(
        samples_dir,
        ".dll",
        _pe_sample(
            machine_type=0x8664,
            dll_characteristics=0x20,
        ),
    )

    partial = SecurityProtectionManager().analyze(partial_id)
    x64 = SecurityProtectionManager().analyze(x64_id)
    partial_results = _protection_map(partial.model_dump())
    x64_results = _protection_map(x64.model_dump())

    assert _status(partial_results, "cfg") == "partial"
    assert _status(x64_results, "high_entropy_va") == "enabled"
    assert _status(x64_results, "safeseh") == "not_applicable"
    assert _status(x64_results, "cet_compatibility") == "unknown"


def test_one_pe_check_failure_preserves_other_results(
    samples_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample_id = _store_sample(
        samples_dir, ".exe", _pe_sample(dll_characteristics=0x40 | 0x100)
    )

    def fail_cfg(_characteristics: int, _state: object) -> object:
        assert _characteristics >= 0
        assert _state is not None
        raise RuntimeError("private parser detail")

    monkeypatch.setattr(
        PEProtectionAnalyzer, "_cfg_result", staticmethod(fail_cfg)
    )
    report = SecurityProtectionManager().analyze(sample_id)
    protections = _protection_map(report.model_dump())

    assert report.status == "partial"
    assert _status(protections, "aslr") == "enabled"
    assert _status(protections, "dep_nx") == "enabled"
    assert _status(protections, "cfg") == "unknown"
    assert any(issue.code == "protection_check_failed" for issue in report.errors)
    assert "private parser detail" not in str(report.model_dump())


def test_malformed_pe_returns_unknown_results_without_path_details(
    samples_dir: Path,
) -> None:
    sample_id = _store_sample(samples_dir, ".exe", b"MZ")

    response = client.post(f"/samples/{sample_id}/security-protections")

    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "failed"
    assert result["errors"][0]["code"] == "malformed_pe"
    assert all(
        protection["status"] == "unknown"
        for protection in result["protections"]
    )
    assert str(samples_dir) not in response.text


def test_elf_pie_nx_full_relro_canary_paths_and_wx(samples_dir: Path) -> None:
    sample_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(
            relro=True,
            bind_now=True,
            canary=True,
            rpath="$ORIGIN/lib",
            runpath="$ORIGIN/plugins",
        ),
    )

    report = SecurityProtectionManager().analyze(sample_id)
    protections = _protection_map(report.model_dump())

    assert report.file_format == "ELF"
    assert report.status == "completed"
    assert _status(protections, "pie") == "enabled"
    assert _status(protections, "nx_stack") == "enabled"
    assert _status(protections, "relro") == "enabled"
    assert _status(protections, "stack_canaries") == "partial"
    assert _status(protections, "rpath") == "enabled"
    assert _status(protections, "runpath") == "enabled"
    assert _status(protections, "w_x_segments") == "enabled"


def test_elf_non_pie_executable_stack_and_no_relro(samples_dir: Path) -> None:
    sample_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(
            file_type=2,
            interpreter=False,
            executable_stack=True,
            relro=False,
        ),
    )

    report = SecurityProtectionManager().analyze(sample_id)
    protections = _protection_map(report.model_dump())

    assert _status(protections, "pie") == "disabled"
    assert _status(protections, "nx_stack") == "disabled"
    assert _status(protections, "relro") == "not_present"
    assert _status(protections, "stack_canaries") == "not_present"


def test_elf_partial_relro_and_shared_object_pie_ambiguity(
    samples_dir: Path,
) -> None:
    relro_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(relro=True, bind_now=False),
    )
    shared_object_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(file_type=3, entrypoint=0, interpreter=False),
    )
    ambiguous_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(file_type=3, entrypoint=0x1000, interpreter=False),
    )

    relro = SecurityProtectionManager().analyze(relro_id)
    shared_object = SecurityProtectionManager().analyze(shared_object_id)
    ambiguous = SecurityProtectionManager().analyze(ambiguous_id)

    assert _status(_protection_map(relro.model_dump()), "relro") == "partial"
    assert (
        _status(_protection_map(shared_object.model_dump()), "pie")
        == "not_applicable"
    )
    assert _status(_protection_map(ambiguous.model_dump()), "pie") == "unknown"


@pytest.mark.parametrize("bind_now_kind", ["bind_now", "flags_1"])
def test_elf_full_relro_accepts_dynamic_now_variants(
    samples_dir: Path, bind_now_kind: str
) -> None:
    sample_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(relro=True, bind_now=True, bind_now_kind=bind_now_kind),
    )

    protections = _protection_map(
        SecurityProtectionManager().analyze(sample_id).model_dump()
    )

    assert _status(protections, "relro") == "enabled"


def test_elf_writable_executable_segment_is_reported_as_observation(
    samples_dir: Path,
) -> None:
    sample_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(writable_executable_segment=True),
    )

    protections = _protection_map(
        SecurityProtectionManager().analyze(sample_id).model_dump()
    )

    assert _status(protections, "w_x_segments") == "disabled"
    assert "runtime" in _string_list(
        protections, "w_x_segments", "limitations"
    )[0]


def test_elf_without_gnu_stack_header_does_not_assume_nx(
    samples_dir: Path,
) -> None:
    sample_id = _store_sample(
        samples_dir,
        ".elf",
        _elf_sample(stack_header=False),
    )

    protections = _protection_map(
        SecurityProtectionManager().analyze(sample_id).model_dump()
    )

    assert _status(protections, "nx_stack") == "not_present"
    assert "platform-dependent" in _text(
        protections, "nx_stack", "explanation"
    )


def test_malformed_elf_returns_unknown_results(samples_dir: Path) -> None:
    sample_id = _store_sample(samples_dir, ".elf", b"\x7fELF")

    report = SecurityProtectionManager().analyze(sample_id)

    assert report.status == "failed"
    assert report.errors[0].code == "malformed_elf"
    assert all(result.status == "unknown" for result in report.protections)


def test_elf_without_symbol_tables_reports_canaries_as_unknown(
    samples_dir: Path,
) -> None:
    sample_id = _store_sample(
        samples_dir, ".elf", build_elf(with_sections=False)
    )

    protections = _protection_map(
        SecurityProtectionManager().analyze(sample_id).model_dump()
    )

    assert _status(protections, "stack_canaries") == "unknown"


def test_one_elf_check_failure_preserves_other_results(
    samples_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample_id = _store_sample(samples_dir, ".elf", _elf_sample(relro=True))
    manager = SecurityProtectionManager()

    def fail_dynamic_scan(_elf: object) -> object:
        assert _elf is not None
        raise RuntimeError("private parser detail")

    monkeypatch.setattr(
        ELFProtectionAnalyzer,
        "_inspect_dynamic",
        staticmethod(fail_dynamic_scan),
    )
    report = manager.analyze(sample_id)
    protections = _protection_map(report.model_dump())

    assert report.status == "partial"
    assert _status(protections, "pie") == "enabled"
    assert _status(protections, "nx_stack") == "enabled"
    assert _status(protections, "relro") == "partial"
    assert any(issue.code == "dynamic_metadata_unavailable" for issue in report.errors)
    assert "private parser detail" not in str(report.model_dump())


@pytest.mark.parametrize(
    ("suffix", "content", "expected_format"),
    [
        (".exe", _pe_sample(), "PE"),
        (".elf", _elf_sample(), "ELF"),
    ],
)
def test_api_returns_structured_pe_and_elf_reports(
    samples_dir: Path,
    suffix: str,
    content: bytes,
    expected_format: str,
) -> None:
    sample_id = _store_sample(samples_dir, suffix, content)

    response = client.post(f"/samples/{sample_id}/security-protections")

    assert response.status_code == 200
    payload = response.json()
    assert payload["sample_id"] == sample_id
    assert payload["file_format"] == expected_format
    assert isinstance(payload["summary"]["unknown"], int)
    assert all(
        {
            "name",
            "file_format",
            "status",
            "evidence",
            "explanation",
            "security_significance",
            "limitations",
        }.issubset(protection)
        for protection in payload["protections"]
    )


def test_api_validates_uuid_and_missing_samples() -> None:
    invalid = client.post("/samples/not-a-uuid/security-protections")
    missing = client.post(
        f"/samples/{uuid4()}/security-protections"
    )

    assert invalid.status_code == 400
    assert invalid.json()["detail"] == "Sample ID must be a UUID."
    assert missing.status_code == 404
    assert missing.json()["detail"] == "Sample was not found."


def test_openapi_documents_security_protection_endpoint() -> None:
    response = client.get("/openapi.json")

    assert response.status_code == 200
    assert "/samples/{sample_id}/security-protections" in response.text
    assert "Assess hardening protections" in response.text


def test_api_reports_unsupported_content_without_parser_details(
    samples_dir: Path,
) -> None:
    sample_id = _store_sample(samples_dir, ".exe", b"not an executable")

    response = client.post(f"/samples/{sample_id}/security-protections")

    assert response.status_code == 200
    assert response.json()["status"] == "unsupported"
    assert response.json()["file_format"] == "unknown"
    assert response.json()["errors"][0]["code"] == "unsupported_format"


def test_api_rejects_storage_extension_and_content_mismatch(
    samples_dir: Path,
) -> None:
    sample_id = _store_sample(samples_dir, ".exe", _elf_sample())

    response = client.post(f"/samples/{sample_id}/security-protections")

    assert response.status_code == 200
    assert response.json()["status"] == "unsupported"
    assert response.json()["file_format"] == "ELF"
    assert response.json()["errors"][0]["code"] == "format_mismatch"


def test_api_enforces_existing_sample_size_limit(samples_dir: Path) -> None:
    sample_id = str(uuid4())
    sample_path = samples_dir / f"{sample_id}.exe"
    with sample_path.open("wb") as sample_file:
        sample_file.write(b"MZ")
        sample_file.truncate(upload_service.MAX_UPLOAD_SIZE + 1)

    response = client.post(f"/samples/{sample_id}/security-protections")

    assert response.status_code == 413
    assert response.json()["detail"] == "Sample exceeds the supported analysis size."


def test_unexpected_api_failure_is_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_analysis(sample_id: str) -> None:
        assert sample_id
        raise RuntimeError("private path D:\\sensitive\\sample.exe")

    monkeypatch.setattr(security_protection_manager, "analyze", fail_analysis)
    response = client.post(f"/samples/{uuid4()}/security-protections")

    assert response.status_code == 500
    assert (
        response.json()["detail"]
        == "Security-protection analysis could not be completed."
    )
    assert "sensitive" not in response.text
