"""Persistent analysis history stored as JSON.

Security rule: only metadata is stored. The password itself is
never passed in here, so it cannot be written to disk by mistake.
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from analysis import Analysis

DEFAULT_PATH: Final = Path(__file__).resolve().parent / "data" / "history.json"
MAX_ENTRIES: Final = 50


def _record(report: Analysis) -> dict[str, Any]:
    """Build one history entry from an Analysis (metadata only)."""
    chars = report.characteristics
    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "length": chars.length,
        "unique_chars": chars.unique_chars,
        "variety": chars.variety,
        "entropy_bits": round(report.entropy_bits, 2),
        "score": report.score,
        "label": report.label,
    }


def load_history(path: Path = DEFAULT_PATH) -> list[dict[str, Any]]:
    """Read the history file.

    Returns an empty list when the file is missing. A corrupt file
    is also treated as empty rather than crashing the application.
    """
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return []
    except (json.JSONDecodeError, OSError):
        return []
    return data if isinstance(data, list) else []


def save_history(entries: list[dict[str, Any]], path: Path = DEFAULT_PATH) -> None:
    """Write history atomically: temp file, then rename.

    Renaming is atomic on the same filesystem, so a crash mid-write
    cannot leave a half-written JSON file behind.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(".tmp")
    with temp_path.open("w", encoding="utf-8") as handle:
        json.dump(entries, handle, indent=2)
    os.replace(temp_path, path)
    # Best effort: the file may contain private metadata.
    try:
        path.chmod(0o600)
    except OSError:
        pass  # e.g. filesystems that do not support permissions


def add_entry(report: Analysis, path: Path = DEFAULT_PATH) -> list[dict[str, Any]]:
    """Append one analysis to the history and keep only the newest ones."""
    entries = load_history(path)
    entries.append(_record(report))
    entries = entries[-MAX_ENTRIES:]
    save_history(entries, path)
    return entries


def clear_history(path: Path = DEFAULT_PATH) -> None:
    """Delete every stored entry."""
    save_history([], path)
