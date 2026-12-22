"""Local file digests. Nothing here leaves the computer."""

import hashlib
import logging
from pathlib import Path

import pefile

from app.threat_intelligence.models import FileHashes

logger = logging.getLogger(__name__)
_CHUNK = 1024 * 1024


def compute_hashes(path: Path, file_format: str) -> FileHashes:
    """Stream the file once for MD5, SHA-1 and SHA-256; add imphash for PE."""
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return FileHashes(
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        imphash=_imphash(path) if file_format == "PE" else None,
    )


def _imphash(path: Path) -> str | None:
    """Hash of the imported function list; None when it cannot be computed."""
    try:
        pe = pefile.PE(str(path), fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            return pe.get_imphash() or None
        finally:
            pe.close()
    except Exception:
        logger.info("Import hash could not be computed.", exc_info=True)
        return None
