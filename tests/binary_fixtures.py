"""Small synthetic PE and ELF fixtures shared by static-analysis tests."""

import struct


def build_pe(
    *,
    with_import: bool = True,
    with_sections: bool = True,
    machine_type: int = 0x14C,
    executable: bool = False,
    code: bytes = b"\x90\xc3",
    with_export: bool = False,
) -> bytes:
    """Build a benign PE32 image with an optional import and section table."""
    data = bytearray(0x400)
    struct.pack_into("<H", data, 0, 0x5A4D)
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    optional_size = 0xF0 if machine_type in (0x8664, 0xAA64) else 0xE0
    optional_magic = 0x20B if optional_size == 0xF0 else 0x10B
    struct.pack_into(
        "<HHIIIHH",
        data,
        0x84,
        machine_type,
        int(with_sections),
        0,
        0,
        0,
        optional_size,
        0x0102,
    )
    optional = 0x98
    struct.pack_into("<H", data, optional, optional_magic)
    if executable:
        code_offset = 0x280 if with_import else 0x200
        struct.pack_into(
            "<I", data, optional + 16, 0x1000 + code_offset - 0x200
        )
    if optional_magic == 0x20B:
        struct.pack_into("<Q", data, optional + 24, 0x140000000)
    else:
        struct.pack_into("<I", data, optional + 28, 0x400000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<I", data, optional + 92, 16)
    if with_import:
        struct.pack_into("<II", data, optional + 96 + 8, 0x1000, 40)
    if with_export:
        export_directory_offset = optional + (112 if optional_magic == 0x20B else 96)
        struct.pack_into("<II", data, export_directory_offset, 0x1000, 0x50)

    section = 0x80 + 24 + optional_size
    raw_size = (
        0x80 + len(code) if executable and with_import else len(code) if executable else 0x200
    )
    struct.pack_into(
        "<8sIIIIIIHHI",
        data,
        section,
        b".text\0\0\0" if executable else b".rdata\0\0",
        raw_size if executable else 0x200,
        0x1000,
        raw_size,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020 if executable else 0xE0000040,
    )
    if with_import:
        struct.pack_into("<IIIII", data, 0x200, 0x1040, 0, 0, 0x1030, 0x1050)
        data[0x230:0x23D] = b"KERNEL32.dll\0"
        struct.pack_into("<II", data, 0x240, 0x1060, 0)
        struct.pack_into("<II", data, 0x250, 0x1060, 0)
        struct.pack_into("<H", data, 0x260, 0)
        data[0x262:0x26E] = b"CreateFileW\0"
    if with_export:
        struct.pack_into(
            "<IIHHIIIIIII",
            data,
            0x200,
            0,
            0,
            0,
            0,
            0x1028,
            1,
            1,
            1,
            0x1038,
            0x103C,
            0x1040,
        )
        data[0x228:0x233] = b"sample.dll\0"
        struct.pack_into("<I", data, 0x238, 0x1080)
        struct.pack_into("<I", data, 0x23C, 0x1044)
        struct.pack_into("<H", data, 0x240, 0)
        data[0x244:0x250] = b"demo_export\0"
    if executable:
        data[code_offset : code_offset + len(code)] = code
    return bytes(data)


def build_elf(
    *,
    with_import: bool = True,
    with_sections: bool = True,
    executable: bool = False,
    code: bytes = b"\x90\xc3",
    with_function_symbol: bool = False,
    machine_type: int = 62,
) -> bytes:
    """Build a benign ELF64 image with optional sections and one dynamic import."""
    include_text = executable or with_function_symbol
    section_names = ["", ".shstrtab", ".dynstr", ".dynsym", ".rela.dyn", ".dynamic"]
    if include_text:
        section_names.append(".text")
    shstrtab = b"\0"
    name_offsets: dict[str, int] = {}
    for name in section_names[1:]:
        name_offsets[name] = len(shstrtab)
        shstrtab += name.encode("ascii") + b"\0"

    dynstr = b"\0libc.so.6\0puts\0demo\0"
    dynsym = bytes(24)
    relocation = b""
    if with_import:
        dynsym += struct.pack("<IBBHQQ", dynstr.index(b"puts"), 0x12, 0, 0, 0, 0)
        relocation = struct.pack("<QQq", 0x4000, (1 << 32) | 7, 0)
    if with_function_symbol:
        dynsym += struct.pack(
            "<IBBHQQ", dynstr.index(b"demo"), 0x12, 0, 6, 0x1000, len(code)
        )
    dynamic = struct.pack("<qQ", 1, 1) + struct.pack("<qQ", 0, 0)

    data = bytearray(64)
    section_offsets: dict[str, int] = {}
    blobs = [
        (".shstrtab", shstrtab, 1),
        (".dynstr", dynstr, 1),
        (".dynsym", dynsym, 8),
        (".rela.dyn", relocation, 8),
        (".dynamic", dynamic, 8),
    ]
    if include_text:
        blobs.append((".text", code, 16))
    for name, blob, alignment in blobs:
        data.extend(bytes((-len(data)) % alignment))
        section_offsets[name] = len(data)
        data.extend(blob)

    section_header_offset = (len(data) + 7) & ~7
    data.extend(bytes(section_header_offset - len(data)))
    section_headers = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (
            name_offsets[".shstrtab"],
            3,
            0,
            0,
            section_offsets[".shstrtab"],
            len(shstrtab),
            0,
            0,
            1,
            0,
        ),
        (
            name_offsets[".dynstr"],
            3,
            0,
            0,
            section_offsets[".dynstr"],
            len(dynstr),
            0,
            0,
            1,
            0,
        ),
        (
            name_offsets[".dynsym"],
            11,
            0,
            0,
            section_offsets[".dynsym"],
            len(dynsym),
            2,
            1,
            8,
            24,
        ),
        (
            name_offsets[".rela.dyn"],
            4,
            0,
            0,
            section_offsets[".rela.dyn"],
            len(relocation),
            3,
            0,
            8,
            24,
        ),
        (
            name_offsets[".dynamic"],
            6,
            0,
            0,
            section_offsets[".dynamic"],
            len(dynamic),
            2,
            0,
            8,
            16,
        ),
    ]
    if include_text:
        section_headers.append(
            (
                name_offsets[".text"],
                1,
                0x6 if executable else 0,
                0x1000,
                section_offsets[".text"],
                len(code),
                0,
                0,
                16,
                0,
            )
        )
    ident = b"\x7fELF" + bytes((2, 1, 1, 0, 0)) + bytes(7)
    entrypoint = 0x1000 if executable else 0
    data[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        3,
        machine_type,
        1,
        entrypoint,
        0,
        section_header_offset if with_sections else 0,
        0,
        64,
        56,
        0,
        64,
        len(section_headers) if with_sections else 0,
        1 if with_sections else 0,
    )
    if with_sections:
        for header in section_headers:
            data.extend(struct.pack("<IIQQQQIIQQ", *header))
    return bytes(data)
