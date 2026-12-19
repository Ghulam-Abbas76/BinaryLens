"""HTTP route for accepting binary samples."""

from dataclasses import asdict
from typing import Literal

from fastapi import APIRouter, File, HTTPException, UploadFile, status
from pydantic import BaseModel

from app.services.upload_service import UploadError, save_uploaded_sample

router = APIRouter()


class PEMachineTypeResponse(BaseModel):
    """PE machine identifier in readable and numeric forms."""

    name: str
    code: int


class PEHeaderResponse(BaseModel):
    """Selected PE and COFF header fields."""

    signature: str
    offset: int
    machine_type: PEMachineTypeResponse
    number_of_sections: int
    timestamp: int
    pointer_to_symbol_table: int
    number_of_symbols: int
    size_of_optional_header: int
    characteristics: int
    optional_header_magic: str


class ELFHeaderResponse(BaseModel):
    """Selected ELF identification and header fields."""

    architecture_class: str
    endianness: str
    elf_version: int
    identification_version: int
    os_abi: str
    os_abi_code: int


class UploadResponse(BaseModel):
    """Public identity, integrity, and format details for an uploaded sample."""

    sample_id: str
    stored_filename: str
    original_filename: str
    size_bytes: int
    sha256: str
    detected_format: Literal["PE", "ELF"]
    architecture: str
    pe_header: PEHeaderResponse | None = None
    elf_header: ELFHeaderResponse | None = None


@router.post(
    "/upload",
    response_model=UploadResponse,
    response_model_exclude_none=True,
    status_code=status.HTTP_201_CREATED,
    tags=["samples"],
)
async def upload_sample(file: UploadFile = File(...)) -> UploadResponse:
    """Validate and store one PE or ELF sample without executing it."""
    try:
        result = await save_uploaded_sample(file)
    except UploadError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    return UploadResponse(**asdict(result))
