"""Bounded PE and ELF header and executable-section inspection."""

import logging
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from app.services.upload_service import MAX_UPLOAD_SIZE
from app.static_analysis.interfaces import FileFormat

logger = logging.getLogger(__name__)

_MAX_SECTIONS = 4_096
_PE_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_ELF_SHF_EXECINSTR = 0x4


class BinaryMetadataError(ValueError):
    """The stored file does not have a safely readable PE or ELF structure."""


@dataclass(frozen=True)
class BinarySection:
    """Section byte range and address metadata needed by static analyzers."""

    name: str
    address: int
    file_offset: int
    byte_size: int
    executable: bool


@dataclass(frozen=True)
class BinaryMetadata:
    """Architecture, entry point, and sections decoded from file headers."""

    file_format: FileFormat
    architecture: str
    bitness: int
    endianness: Literal["little", "big"]
    supported_architecture: bool
    entrypoint: int
    sections: tuple[BinarySection, ...]
    load_address: int | None = None


def detect_binary_metadata(sample_path: Path, file_format: FileFormat) -> BinaryMetadata:
    """Read the binary's headers without executing it or loading whole sections."""
    try:
        sample_size = sample_path.stat().st_size
    except OSError as exc:
        raise BinaryMetadataError("Could not read the stored sample.") from exc
    if sample_size > MAX_UPLOAD_SIZE:
        raise BinaryMetadataError("Sample exceeds the supported analysis size.")
    if file_format == "PE":
        return _read_pe_metadata(sample_path, sample_size)
    if file_format == "ELF":
        return _read_elf_metadata(sample_path)
    raise BinaryMetadataError("Unsupported binary format.")


def _read_pe_metadata(sample_path: Path, sample_size: int) -> BinaryMetadata:
    try:
        with sample_path.open("rb") as sample:
            dos_header = sample.read(64)
            if len(dos_header) < 64 or dos_header[:2] != b"MZ":
                raise BinaryMetadataError("Malformed PE DOS header.")
            pe_offset = struct.unpack_from("<I", dos_header, 0x3C)[0]
            if pe_offset + 24 > sample_size:
                raise BinaryMetadataError("Malformed PE header offset.")

            sample.seek(pe_offset)
            signature_and_coff = sample.read(24)
            if (
                len(signature_and_coff) != 24
                or signature_and_coff[:4] != b"PE\0\0"
            ):
                raise BinaryMetadataError("Malformed PE signature or COFF header.")
            machine, section_count, _, _, _, optional_size, _ = struct.unpack_from(
                "<HHIIIHH", signature_and_coff, 4
            )
            optional_offset = pe_offset + 24
            if (
                optional_size < 32
                or optional_offset + optional_size > sample_size
                or section_count > _MAX_SECTIONS
            ):
                raise BinaryMetadataError("Malformed PE optional header or sections.")
            sample.seek(optional_offset)
            optional = sample.read(optional_size)
            if len(optional) != optional_size:
                raise BinaryMetadataError("Incomplete PE optional header.")
            optional_magic = struct.unpack_from("<H", optional)[0]
            entry_rva = struct.unpack_from("<I", optional, 16)[0]
            if optional_magic == 0x10B and len(optional) >= 32:
                bitness = 32
                image_base = struct.unpack_from("<I", optional, 28)[0]
            elif optional_magic == 0x20B and len(optional) >= 32:
                bitness = 64
                image_base = struct.unpack_from("<Q", optional, 24)[0]
            else:
                raise BinaryMetadataError("Unsupported or malformed PE optional header.")

            machine_info = {
                0x014C: ("x86", 32),
                0x8664: ("x86_64", 64),
                0x01C0: ("ARM", 32),
                0x01C4: ("ARM", 32),
                0xAA64: ("ARM64", 64),
            }.get(machine, (f"unknown_0x{machine:04x}", bitness))
            architecture, machine_bitness = machine_info
            if machine_bitness != bitness:
                raise BinaryMetadataError("PE machine type and bitness do not match.")

            section_offset = optional_offset + optional_size
            if section_offset + section_count * 40 > sample_size:
                raise BinaryMetadataError("Incomplete PE section table.")
            sections: list[BinarySection] = []
            sample.seek(section_offset)
            for _ in range(section_count):
                header = sample.read(40)
                if len(header) != 40:
                    raise BinaryMetadataError("Incomplete PE section table.")
                (
                    raw_name,
                    virtual_size,
                    virtual_address,
                    raw_size,
                    raw_offset,
                    _,
                    _,
                    _,
                    _,
                    characteristics,
                ) = struct.unpack("<8sIIIIIIHHI", header)
                name = raw_name.split(b"\0", 1)[0].decode("ascii", errors="replace")
                if len(sections) >= _MAX_SECTIONS:
                    raise BinaryMetadataError("PE section limit exceeded.")
                sections.append(
                    BinarySection(
                        name=name[:256],
                        address=image_base + virtual_address,
                        file_offset=raw_offset,
                        # Bytes past VirtualSize are file-alignment padding, not code.
                        byte_size=(
                            min(raw_size, virtual_size) if virtual_size else raw_size
                        ),
                        executable=bool(characteristics & _PE_IMAGE_SCN_MEM_EXECUTE),
                    )
                )
    except OSError as exc:
        raise BinaryMetadataError("Could not read the stored sample.") from exc
    except (struct.error, OverflowError) as exc:
        raise BinaryMetadataError("Malformed PE headers.") from exc

    return BinaryMetadata(
        file_format="PE",
        architecture=architecture,
        bitness=bitness,
        endianness="little",
        supported_architecture=architecture in ("x86", "x86_64"),
        entrypoint=image_base + entry_rva,
        sections=tuple(sections),
        load_address=image_base,
    )


def _read_elf_metadata(sample_path: Path) -> BinaryMetadata:
    try:
        with sample_path.open("rb") as sample:
            elf = ELFFile(sample)
            machine = str(elf.header["e_machine"])
            bitness = int(elf.elfclass)
            architecture = {
                "EM_386": "x86",
                "EM_X86_64": "x86_64",
                "EM_ARM": "ARM",
                "EM_AARCH64": "ARM64",
            }.get(machine, machine.lower())
            expected_bitness = {"x86": 32, "x86_64": 64, "ARM": 32, "ARM64": 64}
            if architecture in expected_bitness and expected_bitness[architecture] != bitness:
                raise BinaryMetadataError("ELF machine type and bitness do not match.")

            sections: list[BinarySection] = []
            for section in elf.iter_sections():
                if len(sections) >= _MAX_SECTIONS:
                    raise BinaryMetadataError("ELF section limit exceeded.")
                flags = int(section["sh_flags"])
                section_type = section["sh_type"]
                sections.append(
                    BinarySection(
                        name=str(section.name)[:256],
                        address=int(section["sh_addr"]),
                        file_offset=int(section["sh_offset"]),
                        byte_size=(
                            0
                            if section_type == "SHT_NOBITS"
                            else int(section["sh_size"])
                        ),
                        executable=bool(flags & _ELF_SHF_EXECINSTR),
                    )
                )
            load_addresses = [
                int(segment["p_vaddr"])
                for segment in elf.iter_segments()
                if segment["p_type"] == "PT_LOAD"
            ]
            return BinaryMetadata(
                file_format="ELF",
                architecture=architecture,
                bitness=bitness,
                endianness="little" if elf.little_endian else "big",
                supported_architecture=architecture in ("x86", "x86_64"),
                entrypoint=int(elf.header["e_entry"]),
                sections=tuple(sections),
                load_address=min(load_addresses) if load_addresses else None,
            )
    except BinaryMetadataError:
        raise
    except OSError as exc:
        raise BinaryMetadataError("Could not read the stored sample.") from exc
    except (
        ELFError,
        KeyError,
        IndexError,
        struct.error,
        ValueError,
        OverflowError,
    ) as exc:
        logger.info("Malformed ELF sample encountered during reverse engineering.")
        raise BinaryMetadataError("Malformed ELF headers or sections.") from exc
