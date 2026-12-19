"""Validation and storage logic for uploaded executable samples."""

import hashlib
import json
import logging
import struct
from dataclasses import asdict, dataclass
from pathlib import Path, PureWindowsPath
from typing import Literal
from uuid import uuid4

from fastapi import UploadFile

logger = logging.getLogger(__name__)

MAX_UPLOAD_SIZE = 25 * 1024 * 1024
CHUNK_SIZE = 1024 * 1024
SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"

_PE_EXTENSIONS = {".exe", ".dll", ".sys"}
_ELF_EXTENSION = ".elf"
_PE_SIGNATURE = b"PE\x00\x00"
_ELF_SIGNATURE = b"\x7fELF"
_MAX_PE_SECTIONS = 96
_PE_MACHINE_TYPES = {
    0x014C: ("I386", "x86"),
    0x8664: ("AMD64", "x64"),
    0x01C0: ("ARM", "ARM"),
    0x01C2: ("THUMB", "ARM"),
    0x01C4: ("ARMNT", "ARM"),
    0xAA64: ("ARM64", "ARM64"),
}
_ELF_OS_ABIS = {
    0: "System V",
    1: "HP-UX",
    2: "NetBSD",
    3: "Linux",
    6: "Solaris",
    7: "AIX",
    8: "IRIX",
    9: "FreeBSD",
    10: "Tru64",
    11: "Novell Modesto",
    12: "OpenBSD",
    13: "OpenVMS",
    14: "NonStop Kernel",
    15: "AROS",
    16: "Fenix OS",
    17: "CloudABI",
    18: "OpenVOS",
}


class UploadError(Exception):
    """An expected upload rejection with its HTTP response details."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


@dataclass(frozen=True)
class PEMachineType:
    """Readable and numeric representation of a PE machine identifier."""

    name: str
    code: int


@dataclass(frozen=True)
class PEHeaderMetadata:
    """Selected PE and COFF header fields extracted from the sample."""

    signature: str
    offset: int
    machine_type: PEMachineType
    number_of_sections: int
    timestamp: int
    pointer_to_symbol_table: int
    number_of_symbols: int
    size_of_optional_header: int
    characteristics: int
    optional_header_magic: str


@dataclass(frozen=True)
class ELFHeaderMetadata:
    """Selected ELF identification and file-header fields."""

    architecture_class: str
    endianness: str
    elf_version: int
    identification_version: int
    os_abi: str
    os_abi_code: int


@dataclass(frozen=True)
class SavedSample:
    """Identity, content hash, and format metadata for a stored sample."""

    sample_id: str
    stored_filename: str
    original_filename: str
    size_bytes: int
    sha256: str
    detected_format: Literal["PE", "ELF"]
    architecture: str
    pe_header: PEHeaderMetadata | None
    elf_header: ELFHeaderMetadata | None


def _extract_pe_metadata(file_path: Path, file_size: int) -> PEHeaderMetadata:
    """Validate and extract selected PE and COFF header information."""
    if file_size < 64:
        raise UploadError(400, "Malformed PE file: incomplete DOS header.")

    with file_path.open("rb") as sample:
        dos_header = sample.read(64)
        pe_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]

        if pe_offset < 64 or pe_offset + 24 > file_size:
            raise UploadError(400, "Malformed PE file: invalid PE header offset.")

        sample.seek(pe_offset)
        pe_and_coff = sample.read(24)
        if len(pe_and_coff) != 24 or pe_and_coff[:4] != _PE_SIGNATURE:
            raise UploadError(400, "Malformed PE file: missing PE signature.")

        (
            machine,
            section_count,
            timestamp,
            symbol_table_offset,
            symbol_count,
            optional_size,
            characteristics,
        ) = struct.unpack("<HHIIIHH", pe_and_coff[4:])
        if machine == 0 or not 1 <= section_count <= _MAX_PE_SECTIONS:
            raise UploadError(400, "Malformed PE file: invalid COFF header.")
        if optional_size < 2:
            raise UploadError(400, "Malformed PE file: missing optional header.")

        optional_header_offset = pe_offset + 24
        section_table_offset = optional_header_offset + optional_size
        section_table_size = section_count * 40
        if section_table_offset + section_table_size > file_size:
            raise UploadError(400, "Malformed PE file: truncated section table.")

        sample.seek(optional_header_offset)
        optional_magic_data = sample.read(2)
        if len(optional_magic_data) != 2:
            raise UploadError(400, "Malformed PE file: incomplete optional header.")
        optional_magic = struct.unpack("<H", optional_magic_data)[0]
        optional_header_names = {0x10B: "PE32", 0x20B: "PE32+"}
        minimum_optional_size = {0x10B: 96, 0x20B: 112}.get(optional_magic)
        if minimum_optional_size is None or optional_size < minimum_optional_size:
            raise UploadError(400, "Malformed PE file: invalid optional header.")

    machine_name, _ = _PE_MACHINE_TYPES.get(
        machine, (f"UNKNOWN_0x{machine:04X}", "unknown")
    )
    return PEHeaderMetadata(
        signature="PE",
        offset=pe_offset,
        machine_type=PEMachineType(name=machine_name, code=machine),
        number_of_sections=section_count,
        timestamp=timestamp,
        pointer_to_symbol_table=symbol_table_offset,
        number_of_symbols=symbol_count,
        size_of_optional_header=optional_size,
        characteristics=characteristics,
        optional_header_magic=optional_header_names[optional_magic],
    )


def _extract_elf_metadata(file_path: Path, file_size: int) -> ELFHeaderMetadata:
    """Validate and extract ELF class, byte order, version, and OS ABI."""
    with file_path.open("rb") as sample:
        identification = sample.read(16)
        if len(identification) != 16 or identification[:4] != _ELF_SIGNATURE:
            raise UploadError(400, "Malformed ELF file: incomplete identification.")

        elf_class = identification[4]
        elf_data = identification[5]
        if elf_class not in (1, 2) or elf_data not in (1, 2):
            raise UploadError(400, "Malformed ELF file: invalid class or byte order.")
        identification_version = identification[6]
        if identification_version != 1:
            raise UploadError(400, "Malformed ELF file: invalid identification version.")

        byte_order = "<" if elf_data == 1 else ">"
        header_size = 52 if elf_class == 1 else 64
        if file_size < header_size:
            raise UploadError(400, "Malformed ELF file: truncated file header.")

        sample.seek(0)
        header = sample.read(header_size)
        elf_type, machine, version = struct.unpack_from(byte_order + "HHI", header, 16)
        declared_header_size = struct.unpack_from(
            byte_order + "H", header, 40 if elf_class == 1 else 52
        )[0]
        if elf_type not in (1, 2, 3, 4) or machine == 0 or version != 1:
            raise UploadError(400, "Malformed ELF file: invalid file header.")
        if declared_header_size != header_size:
            raise UploadError(400, "Malformed ELF file: invalid header size.")

    os_abi_code = identification[7]
    return ELFHeaderMetadata(
        architecture_class="ELF32" if elf_class == 1 else "ELF64",
        endianness="little" if elf_data == 1 else "big",
        elf_version=version,
        identification_version=identification_version,
        os_abi=_ELF_OS_ABIS.get(os_abi_code, "Unknown"),
        os_abi_code=os_abi_code,
    )


def _identify_and_extract_metadata(
    file_path: Path, file_size: int
) -> tuple[
    Literal["PE", "ELF"],
    str,
    PEHeaderMetadata | None,
    ELFHeaderMetadata | None,
]:
    """Identify the format from content and extract its format-specific headers."""
    with file_path.open("rb") as sample:
        signature = sample.read(4)

    if signature[:2] == b"MZ":
        pe_header = _extract_pe_metadata(file_path, file_size)
        architecture = _PE_MACHINE_TYPES.get(
            pe_header.machine_type.code, ("", "unknown")
        )[1]
        return "PE", architecture, pe_header, None
    if signature == _ELF_SIGNATURE:
        elf_header = _extract_elf_metadata(file_path, file_size)
        architecture = "32-bit" if elf_header.architecture_class == "ELF32" else "64-bit"
        return "ELF", architecture, None, elf_header

    raise UploadError(400, "Unsupported binary format.")


def _get_actual_file_size(file_path: Path) -> int:
    """Read the size of the completed temporary file from the filesystem."""
    return file_path.stat().st_size


def _calculate_sha256(file_path: Path) -> str:
    """Calculate a sample's SHA256 digest by reading its actual stored bytes."""
    digest = hashlib.sha256()
    with file_path.open("rb") as sample:
        while True:
            chunk = sample.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


async def save_uploaded_sample(upload: UploadFile) -> SavedSample:
    """Stream, validate, and store an uploaded sample using generated paths."""
    original_filename = upload.filename or ""
    extension = PureWindowsPath(original_filename).suffix.lower()
    if extension not in _PE_EXTENSIONS and extension != _ELF_EXTENSION:
        raise UploadError(400, "Unsupported file extension. Use .exe, .dll, .sys, or .elf.")

    expected_format: Literal["PE", "ELF"] = (
        "ELF" if extension == _ELF_EXTENSION else "PE"
    )
    sample_id = str(uuid4())
    temporary_path = SAMPLES_DIR / f".{sample_id}.part"
    temporary_metadata_path = SAMPLES_DIR / f".{sample_id}.metadata.part"
    stored_filename = f"{sample_id}{extension}"
    destination_path = SAMPLES_DIR / stored_filename
    metadata_path = SAMPLES_DIR / f"{sample_id}.metadata.json"
    size_bytes = 0
    sample_published = False
    metadata_published = False

    try:
        # The client-supplied filename is never used in either storage path.
        SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
        with temporary_path.open("xb") as temporary_file:
            while True:
                chunk = await upload.read(CHUNK_SIZE)
                if not chunk:
                    break
                size_bytes += len(chunk)
                if size_bytes > MAX_UPLOAD_SIZE:
                    raise UploadError(413, "File exceeds the 25 MB upload limit.")
                temporary_file.write(chunk)

        size_bytes = _get_actual_file_size(temporary_path)
        if size_bytes == 0:
            raise UploadError(400, "Uploaded file is empty.")

        (
            detected_format,
            architecture,
            pe_header,
            elf_header,
        ) = _identify_and_extract_metadata(temporary_path, size_bytes)
        if detected_format != expected_format:
            raise UploadError(
                400,
                f"File extension does not match detected {detected_format} format.",
            )

        sha256 = _calculate_sha256(temporary_path)
        with temporary_metadata_path.open("x", encoding="utf-8") as metadata_file:
            json.dump(
                {
                    "original_filename": original_filename,
                    "size_bytes": size_bytes,
                    "sha256": sha256,
                    "detected_format": detected_format,
                    "architecture": architecture,
                    "pe_header": asdict(pe_header) if pe_header is not None else None,
                    "elf_header": asdict(elf_header) if elf_header is not None else None,
                },
                metadata_file,
                ensure_ascii=True,
            )
        temporary_metadata_path.replace(metadata_path)
        metadata_published = True
        # Publish only fully written and validated samples and their display metadata.
        temporary_path.replace(destination_path)
        sample_published = True
    except UploadError:
        raise
    except OSError as exc:
        logger.exception("Could not store uploaded sample.")
        if metadata_published:
            try:
                metadata_path.unlink(missing_ok=True)
            except OSError:
                logger.exception("Could not remove incomplete sample metadata.")
        if sample_published:
            try:
                destination_path.unlink(missing_ok=True)
            except OSError:
                logger.exception("Could not remove sample after metadata failure.")
        raise UploadError(500, "Unable to store uploaded file.") from exc
    finally:
        # Failed requests must not leave partial or rejected uploads behind.
        for temporary_file in (temporary_path, temporary_metadata_path):
            try:
                temporary_file.unlink(missing_ok=True)
            except OSError:
                logger.exception("Could not remove temporary uploaded sample.")

    return SavedSample(
        sample_id=sample_id,
        stored_filename=stored_filename,
        original_filename=original_filename,
        size_bytes=size_bytes,
        sha256=sha256,
        detected_format=detected_format,
        architecture=architecture,
        pe_header=pe_header,
        elf_header=elf_header,
    )
