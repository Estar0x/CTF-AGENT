from __future__ import annotations

import shutil
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
VENDOR_ROOT = PROJECT_ROOT / "vendor"


def vendored_dirsearch_path() -> Path:
    return VENDOR_ROOT / "dirsearch" / "dirsearch.py"


def vendored_sqlmap_path() -> Path:
    return VENDOR_ROOT / "sqlmap" / "sqlmap.py"


def resolve_dirsearch_command() -> list[str] | None:
    vendored = vendored_dirsearch_path()
    if vendored.is_file():
        return [sys.executable, str(vendored)]
    installed = shutil.which("dirsearch")
    if installed:
        return [installed]
    return None


def resolve_sqlmap_command() -> list[str] | None:
    vendored = vendored_sqlmap_path()
    if vendored.is_file():
        return [sys.executable, str(vendored)]
    installed = shutil.which("sqlmap")
    if installed:
        return [installed]
    return None


def is_tool_available(command_name: str) -> bool:
    if command_name == "dirsearch":
        return resolve_dirsearch_command() is not None
    if command_name == "sqlmap":
        return resolve_sqlmap_command() is not None
    return shutil.which(command_name) is not None
