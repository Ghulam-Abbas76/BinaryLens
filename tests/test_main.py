"""Tests for the BinaryLens API application."""

import hashlib
import json
import struct
from pathlib import Path
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import upload_service

client = TestClient(app)


def make_pe_file(machine_type: int = 0x14C) -> bytes:
    """Build a minimal structurally valid PE sample for upload tests."""
    pe_offset = 0x80
    optional_magic = 0x20B if machine_type in (0x8664, 0xAA64) else 0x10B
    optional_size = 240 if optional_magic == 0x20B else 224
    data = bytearray(pe_offset + 24 + optional_size + 40)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH",
        data,
        pe_offset + 4,
        machine_type,
        1,
        0,
        0,
        0,
        optional_size,
        0x0102,
    )
    struct.pack_into("<H", data, pe_offset + 24, optional_magic)
    return bytes(data)


def make_elf_file(
    elf_class: int = 2, data_encoding: int = 1, os_abi: int = 0
) -> bytes:
    """Build a minimal structurally valid ELF sample for upload tests."""
    header_size = 52 if elf_class == 1 else 64
    byte_order = "<" if data_encoding == 1 else ">"
    machine_type = 3 if elf_class == 1 else 62
    data = bytearray(header_size)
    data[:8] = b"\x7fELF" + bytes((elf_class, data_encoding, 1, os_abi))
    struct.pack_into(byte_order + "HHI", data, 16, 2, machine_type, 1)
    struct.pack_into(
        byte_order + "H", data, 40 if elf_class == 1 else 52, header_size
    )
    return bytes(data)


@pytest.fixture
def samples_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(upload_service, "SAMPLES_DIR", tmp_path)
    return tmp_path


def test_health_check() -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize(
    ("filename", "content", "detected_format"),
    [
        ("program.exe", make_pe_file(), "PE"),
        ("library.dll", make_pe_file(), "PE"),
        ("driver.sys", make_pe_file(), "PE"),
        ("program.elf", make_elf_file(), "ELF"),
    ],
)
def test_upload_accepts_valid_binary(
    samples_dir: Path, filename: str, content: bytes, detected_format: str
) -> None:
    response = client.post(
        "/upload",
        files={"file": (filename, content, "application/octet-stream")},
    )

    assert response.status_code == 201
    result = response.json()
    stored_path = samples_dir / result["stored_filename"]
    assert result["detected_format"] == detected_format
    assert result["size_bytes"] == len(content)
    assert result["original_filename"] == filename
    assert result["sha256"] == hashlib.sha256(content).hexdigest()
    UUID(result["sample_id"])
    assert result["stored_filename"] == f"{result['sample_id']}{Path(filename).suffix}"
    assert stored_path.read_bytes() == content
    assert stored_path.name != filename
    assert stored_path.parent == samples_dir
    metadata_path = samples_dir / f"{result['sample_id']}.metadata.json"
    saved_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    assert saved_metadata["original_filename"] == filename
    assert saved_metadata["size_bytes"] == result["size_bytes"]
    assert saved_metadata["sha256"] == result["sha256"]
    assert saved_metadata["detected_format"] == detected_format
    assert saved_metadata["architecture"] == result["architecture"]
    if detected_format == "PE":
        assert saved_metadata["pe_header"] == result["pe_header"]
    else:
        assert saved_metadata["elf_header"] == result["elf_header"]
    if detected_format == "PE":
        assert result["architecture"] == "x86"
        assert result["pe_header"]["signature"] == "PE"
        assert result["pe_header"]["offset"] == 0x80
        assert result["pe_header"]["machine_type"] == {
            "name": "I386",
            "code": 0x14C,
        }
        assert result["pe_header"]["optional_header_magic"] == "PE32"
        assert "elf_header" not in result
    else:
        assert result["architecture"] == "64-bit"
        assert result["elf_header"]["architecture_class"] == "ELF64"
        assert result["elf_header"]["endianness"] == "little"
        assert result["elf_header"]["elf_version"] == 1
        assert result["elf_header"]["os_abi"] == "System V"
        assert "pe_header" not in result


@pytest.mark.parametrize(
    ("machine_type", "machine_name", "architecture", "optional_magic"),
    [
        (0x8664, "AMD64", "x64", "PE32+"),
        (0x01C0, "ARM", "ARM", "PE32"),
        (0x01C4, "ARMNT", "ARM", "PE32"),
        (0xAA64, "ARM64", "ARM64", "PE32+"),
    ],
)
def test_upload_extracts_supported_pe_architectures(
    samples_dir: Path,
    machine_type: int,
    machine_name: str,
    architecture: str,
    optional_magic: str,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "architecture.exe",
                make_pe_file(machine_type),
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 201
    result = response.json()
    assert result["architecture"] == architecture
    assert result["pe_header"]["machine_type"] == {
        "name": machine_name,
        "code": machine_type,
    }
    assert result["pe_header"]["optional_header_magic"] == optional_magic


def test_upload_extracts_elf32_big_endian_and_os_abi(
    samples_dir: Path,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                "linux32.elf",
                make_elf_file(elf_class=1, data_encoding=2, os_abi=3),
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 201
    result = response.json()
    assert result["architecture"] == "32-bit"
    assert result["elf_header"] == {
        "architecture_class": "ELF32",
        "endianness": "big",
        "elf_version": 1,
        "identification_version": 1,
        "os_abi": "Linux",
        "os_abi_code": 3,
    }


@pytest.mark.parametrize(
    ("filename", "content", "status_code", "message"),
    [
        ("sample.txt", make_pe_file(), 400, "Unsupported file extension."),
        (
            "sample.exe",
            make_elf_file(),
            400,
            "File extension does not match detected ELF format.",
        ),
        (
            "sample.elf",
            make_pe_file(),
            400,
            "File extension does not match detected PE format.",
        ),
        ("empty.exe", b"", 400, "Uploaded file is empty."),
        ("broken.exe", b"MZ", 400, "Malformed PE file: incomplete DOS header."),
        (
            "broken.elf",
            b"\x7fELF",
            400,
            "Malformed ELF file: incomplete identification.",
        ),
        ("not-a-binary.exe", b"plain text", 400, "Unsupported binary format."),
    ],
)
def test_upload_rejects_invalid_sample_and_cleans_up(
    samples_dir: Path,
    filename: str,
    content: bytes,
    status_code: int,
    message: str,
) -> None:
    response = client.post(
        "/upload",
        files={"file": (filename, content, "application/octet-stream")},
    )

    assert response.status_code == status_code
    assert message in response.json()["detail"]
    assert list(samples_dir.iterdir()) == []


def test_upload_rejects_files_over_limit_and_cleans_up(samples_dir: Path) -> None:
    oversized_file = b"MZ" + bytes(upload_service.MAX_UPLOAD_SIZE)

    response = client.post(
        "/upload",
        files={"file": ("large.exe", oversized_file, "application/octet-stream")},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "File exceeds the 25 MB upload limit."
    assert list(samples_dir.iterdir()) == []


def test_upload_accepts_file_at_size_limit(samples_dir: Path) -> None:
    content = make_pe_file()
    content += bytes(upload_service.MAX_UPLOAD_SIZE - len(content))

    response = client.post(
        "/upload",
        files={"file": ("large-but-valid.exe", content, "application/octet-stream")},
    )

    assert response.status_code == 201
    assert response.json()["size_bytes"] == upload_service.MAX_UPLOAD_SIZE
    stored_path = samples_dir / response.json()["stored_filename"]
    assert stored_path.stat().st_size == len(content)


def test_upload_uses_generated_storage_path_for_traversal_filename(
    samples_dir: Path,
) -> None:
    response = client.post(
        "/upload",
        files={
            "file": (
                r"..\..\outside.exe",
                make_pe_file(),
                "application/octet-stream",
            )
        },
    )

    assert response.status_code == 201
    result = response.json()
    UUID(result["sample_id"])
    assert result["original_filename"] == r"..\..\outside.exe"
    assert result["stored_filename"] == f"{result['sample_id']}.exe"
    assert {
        path.name for path in samples_dir.iterdir()
    } == {
        result["stored_filename"],
        f"{result['sample_id']}.metadata.json",
    }
