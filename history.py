import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from analysis import Analysis

DEFAULT_PATH: Final = Path(__file__).resolve().parent / "data" / "history.json"
MAX_ENTRIES: Final = 50


def _record(report: Analysis) -> dict[str, Any]:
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
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return []
    except (json.JSONDecodeError, OSError):
        return []
    return data if isinstance(data, list) else []


def save_history(entries: list[dict[str, Any]], path: Path = DEFAULT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(".tmp")
    with temp_path.open("w", encoding="utf-8") as handle:
        json.dump(entries, handle, indent=2)
    os.replace(temp_path, path)

    try:
        path.chmod(0o600)
    except OSError:
        pass


def add_entry(report: Analysis, path: Path = DEFAULT_PATH) -> list[dict[str, Any]]:
    entries = load_history(path)
    entries.append(_record(report))
    entries = entries[-MAX_ENTRIES:]
    save_history(entries, path)
    return entries


def clear_history(path: Path = DEFAULT_PATH) -> None:
    save_history([], path)
