"""JSON persistence for controller state."""

from __future__ import annotations

import json
import os
import shutil
from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any


class StateFileError(RuntimeError):
    """An existing state file cannot be read or decoded."""


def load(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, ValueError, RecursionError) as exc:
        raise StateFileError(f"Cannot read {path}: {exc}") from exc


def save(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # A private staging directory keeps bearer keys private while retaining the file's mode.
    with TemporaryDirectory(dir=path.parent) as staging:
        tmp = Path(staging) / path.name
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        # Cached stores may have last read the destination before it was damaged.
        load(path, None)
        with suppress(FileNotFoundError):
            shutil.copymode(path, tmp)
        tmp.replace(path)
