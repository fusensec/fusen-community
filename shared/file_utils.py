"""File and language utilities.

Direct port of the SAST tool's ``utils.py`` with the same behavior.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Optional


LANGUAGE_MAP = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp",
    ".rs": "rust", ".kt": "kotlin", ".swift": "swift",
    ".scala": "scala", ".sh": "bash", ".yaml": "yaml",
    ".yml": "yaml", ".tf": "terraform", ".sql": "sql",
}


def detect_language(file_path: str) -> str:
    """Detect language from file extension. Defaults to ``unknown``."""
    return LANGUAGE_MAP.get(Path(file_path).suffix.lower(), "unknown")


def read_file_safe(path: str, max_bytes: int = 5_000_000) -> Optional[str]:
    """Read a file with encoding fallback and size limit."""
    try:
        p = Path(path)
        if not p.exists() or p.stat().st_size > max_bytes:
            return None
        for enc in ("utf-8", "latin-1", "utf-16"):
            try:
                return p.read_text(encoding=enc)
            except UnicodeDecodeError:
                continue
    except (IOError, OSError):
        return None
    return None


def extract_context(file_path: str, line: int, window: int = 25) -> str:
    """Extract numbered code context around a finding."""
    content = read_file_safe(file_path)
    if not content:
        return "<source not available>"
    lines = content.splitlines()
    start = max(0, line - 1 - window)
    end = min(len(lines), line + window)
    numbered = []
    for i in range(start, end):
        marker = ">>" if i == line - 1 else "  "
        numbered.append(f"{marker} {i + 1:5d} | {lines[i]}")
    return "\n".join(numbered)


def extract_function_context(
    file_path: str, line: int, max_lines: int = 80
) -> str:
    """Heuristically extract the enclosing function.

    Walks upward from the finding looking for a line with lower
    indentation that starts with a function/class keyword.
    """
    content = read_file_safe(file_path)
    if not content:
        return extract_context(file_path, line)
    lines = content.splitlines()
    if not lines:
        return "<source not available>"
    idx = min(line - 1, len(lines) - 1)
    indent = len(lines[idx]) - len(lines[idx].lstrip())
    start = idx
    for i in range(idx - 1, max(0, idx - 200), -1):
        stripped = lines[i].lstrip()
        if not stripped or stripped.startswith(("#", "//", "*", "/*")):
            continue
        cur_indent = len(lines[i]) - len(lines[i].lstrip())
        if cur_indent < indent and (
            stripped.startswith(
                ("def ", "function ", "func ", "public ", "private ",
                 "protected ", "class ", "async def ")
            )
            or stripped.endswith(":")
        ):
            start = i
            break
    end = min(len(lines), start + max_lines)
    numbered = []
    for i in range(start, end):
        marker = ">>" if i == line - 1 else "  "
        numbered.append(f"{marker} {i + 1:5d} | {lines[i]}")
    return "\n".join(numbered)


def sanitize_filename(name: str) -> str:
    """Replace unsafe characters in a filename."""
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)


def severity_rank(sev: str) -> int:
    """Sort key: CRITICAL first."""
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3,
             "INFO": 4, "UNKNOWN": 5}
    return order.get(str(sev).upper(), 5)


def file_hash(path: str) -> str:
    """Short content hash used for cache keys."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()[:12]
    except IOError:
        return "unknown"