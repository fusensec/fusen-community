"""Safe archive extraction."""
from __future__ import annotations

import logging
import tarfile
import zipfile
from pathlib import Path

logger = logging.getLogger(__name__)


class ExtractError(Exception):
    """User-facing extraction failure."""


_MAX_EXTRACTED_BYTES = 500 * 1024 * 1024   # 500 MB
_MAX_FILE_COUNT = 10_000


def _safe_join(base: Path, name: str) -> Path:
    """Return a resolved path under ``base`` or raise."""
    # Normalise to a relative path under base
    p = (base / name).resolve()
    try:
        p.relative_to(base.resolve())
    except ValueError:
        raise ExtractError(
            f"Archive entry escapes base directory: {name!r}"
        )
    return p


def _check_size(total: int) -> None:
    if total > _MAX_EXTRACTED_BYTES:
        raise ExtractError(
            f"Extracted archive exceeds "
            f"{_MAX_EXTRACTED_BYTES // (1024 * 1024)} MB limit."
        )


def extract_archive(archive_path: Path, dest: Path) -> None:
    """Extract a zip/tar archive into ``dest`` safely."""
    dest.mkdir(parents=True, exist_ok=True)
    lower = archive_path.name.lower()

    if lower.endswith(".zip"):
        _extract_zip(archive_path, dest)
    elif lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2")):
        _extract_tar(archive_path, dest)
    else:
        raise ExtractError(
            f"Unsupported archive format: {archive_path.name}"
        )


def _extract_zip(archive_path: Path, dest: Path) -> None:
    total = 0
    count = 0
    with zipfile.ZipFile(archive_path) as zf:
        for info in zf.infolist():
            count += 1
            if count > _MAX_FILE_COUNT:
                raise ExtractError("Archive contains too many files.")
            if info.is_dir():
                continue
            total += info.file_size
            _check_size(total)
            target = _safe_join(dest, info.filename)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    out.write(chunk)


def _extract_tar(archive_path: Path, dest: Path) -> None:
    total = 0
    count = 0
    with tarfile.open(archive_path, "r:*") as tf:
        for member in tf.getmembers():
            count += 1
            if count > _MAX_FILE_COUNT:
                raise ExtractError("Archive contains too many files.")
            if member.issym() or member.islnk():
                logger.debug("Skipping link: %s", member.name)
                continue
            if member.isdir():
                continue
            if not member.isfile():
                continue
            total += member.size
            _check_size(total)
            target = _safe_join(dest, member.name)
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, open(target, "wb") as out:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    out.write(chunk)
