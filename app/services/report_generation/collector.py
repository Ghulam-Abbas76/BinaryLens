"""Bounded sample metadata collection for generated security reports."""

import hashlib
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, cast
from typing import cast

logger = logging.getLogger(__name__)

_HASH_CHUNK_SIZE = 1024 * 1024
_MAX_METADATA_BYTES = 64 * 1024
_MAX_FILENAME_CHARACTERS = 4_096


@dataclass(frozen=True)
class StoredUploadMetadata:
    """Validated display/header metadata persisted by the upload service."""

    original_filename: str | None = None
    original_filename_truncated: bool = False
    architecture: str | None = None
    pe_header: Mapping[str, object] | None = None
    elf_header: Mapping[str, object] | None = None


class ReportMetadataError(OSError):
    """Raised when required stored-sample metadata cannot be collected."""


def collect_file_metadata(
    sample_path: Path, sample_id: str
) -> tuple[int, str, StoredUploadMetadata]:
    """Return size and SHA-256 from the resolved sample, plus saved display name."""
    try:
        size_bytes = sample_path.stat().st_size
        digest = hashlib.sha256()
        with sample_path.open("rb") as sample:
            while True:
                chunk = sample.read(_HASH_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError as exc:
        logger.exception("Could not read the resolved sample for report metadata.")
        raise ReportMetadataError(
            "Required sample metadata could not be collected."
        ) from exc

    upload_metadata = _read_upload_metadata(
        sample_path.parent / f"{sample_id}.metadata.json"
    )
    return size_bytes, digest.hexdigest(), upload_metadata


def _read_upload_metadata(metadata_path: Path) -> StoredUploadMetadata:
    """Read only the UUID-derived display-metadata sidecar, never a caller path."""
    try:
        resolved_root = metadata_path.parent.resolve(strict=True)
        resolved_metadata = metadata_path.resolve(strict=True)
        resolved_metadata.relative_to(resolved_root)
        if resolved_metadata.stat().st_size > _MAX_METADATA_BYTES:
            logger.warning("Sample display metadata exceeds its read limit.")
            return StoredUploadMetadata()
        raw_document: object = json.loads(
            resolved_metadata.read_text(encoding="utf-8")
        )
    except FileNotFoundError:
        return StoredUploadMetadata()
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError):
        logger.warning("Sample display metadata is unavailable or malformed.")
        return StoredUploadMetadata()

    if not isinstance(raw_document, dict):
        return StoredUploadMetadata()
    document = cast(dict[str, object], raw_document)
    value = document.get("original_filename")
    architecture = document.get("architecture")
    pe_header = document.get("pe_header")
    elf_header = document.get("elf_header")
    return StoredUploadMetadata(
        original_filename=(
            value[:_MAX_FILENAME_CHARACTERS] if isinstance(value, str) else None
        ),
        original_filename_truncated=(
            isinstance(value, str) and len(value) > _MAX_FILENAME_CHARACTERS
        ),
        architecture=architecture if isinstance(architecture, str) else None,
        pe_header=(
            cast(Mapping[str, object], pe_header)
            if isinstance(pe_header, dict)
            else None
        ),
        elf_header=(
            cast(Mapping[str, object], elf_header)
            if isinstance(elf_header, dict)
            else None
        ),
    )
