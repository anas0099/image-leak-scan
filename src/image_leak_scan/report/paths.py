"""Path display helper shared by the reporters."""

from __future__ import annotations

import os
from pathlib import Path


def display_path(path: Path, base: Path | None = None) -> str:
    """Path relative to ``base`` (default: cwd) when possible, with forward slashes."""
    base = base or Path.cwd()
    try:
        rel = os.path.relpath(path.resolve(), base.resolve())
    except ValueError:
        return path.as_posix()
    if rel.startswith(".."):
        return path.resolve().as_posix()
    return Path(rel).as_posix()
