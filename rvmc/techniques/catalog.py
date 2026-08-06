"""Load ``technique-catalog.yaml`` into :class:`Technique` models — the ONLY yaml import here.

Mirrors ``artwork-autopsy/src/autopsy/runtime/catalog.py``: the YAML sits beside this module as the
single source of truth (identical in a dev checkout and an installed wheel — resolved via
``Path(__file__).parent``), every field is defensively coerced so a sparse/malformed entry degrades
to empty rather than crashing the loader, the parse is cached once per process, and a ``_fallback``
technique is REQUIRED (the open-world tail used when no named technique fits).

A new technique is a pure YAML edit — no code change here.
"""

from __future__ import annotations

import functools
from pathlib import Path

import yaml

from rvmc.techniques.models import Technique

_CATALOG_PATH = Path(__file__).resolve().parent / "technique-catalog.yaml"


def _catalog_path(explicit: str | Path | None) -> Path:
    if explicit is not None:
        return Path(explicit)
    if _CATALOG_PATH.is_file():
        return _CATALOG_PATH
    raise FileNotFoundError(f"technique-catalog.yaml not found at {_CATALOG_PATH}")


# --- defensive coercers: tolerate None / wrong-type from YAML, never throw (autopsy pattern) --------
def _str_list(raw: object) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw if x is not None]
    return []


def _step_list(raw: object) -> list[dict[str, object]]:
    """Keep only dict entries — a scalar/typo'd step is dropped, not fataled."""
    if isinstance(raw, list):
        return [dict(item) for item in raw if isinstance(item, dict)]
    return []


def _text(raw: object) -> str:
    return str(raw or "").strip()


def _build_technique(entry: dict[str, object]) -> Technique:
    return Technique(
        id=str(entry["id"]),  # the ONLY hard-required key (KeyError otherwise)
        name=str(entry.get("name", entry["id"])),
        aliases=_str_list(entry.get("aliases")),
        when_to_use=_text(entry.get("when_to_use")),
        problem=_text(entry.get("problem")),
        tools=_str_list(entry.get("tools")),
        steps=_step_list(entry.get("steps")),
        caveats=_step_list(entry.get("caveats")),
        guidance=_text(entry.get("guidance")),
        notes=_text(entry.get("notes")),
    )


@functools.lru_cache(maxsize=8)
def _load_cached(path: str) -> tuple[tuple[Technique, ...], Technique]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"technique-catalog.yaml at {path} is not a mapping")
    # Skip a malformed entry (non-dict, or missing the required ``id``) rather than letting one bad
    # record crash the whole catalog path — a technique with no id is unusable, not fatal.
    techniques = tuple(
        _build_technique(e)
        for e in (raw.get("techniques") or [])
        if isinstance(e, dict) and e.get("id")
    )
    fb = raw.get("_fallback")
    if not isinstance(fb, dict):
        raise ValueError("technique-catalog.yaml missing the required `_fallback` technique")
    return techniques, _build_technique(fb)


def load_techniques(path: str | Path | None = None) -> tuple[tuple[Technique, ...], Technique]:
    """Return ``(techniques, fallback)``. Parsed once per resolved path (lru-cached)."""
    return _load_cached(str(_catalog_path(path)))


def technique_index() -> list[dict[str, str]]:
    """The compact menu the agent browses: one ``{id, name, when_to_use}`` per technique."""
    techniques, _ = load_techniques()
    return [{"id": t.id, "name": t.name, "when_to_use": t.when_to_use} for t in techniques]


def get_technique(technique_id: str) -> Technique:
    """The full technique for ``technique_id``; the ``_fallback`` technique if the id is unknown."""
    techniques, fallback = load_techniques()
    for t in techniques:
        if t.id == technique_id:
            return t
    return fallback


def index_prose(limit: int = 20) -> str:
    """The technique menu as prose for the agent's system prompt — ``- id — when_to_use`` lines."""
    techniques, _ = load_techniques()
    return "\n".join(f"- {t.index_line()}" for t in techniques[:limit])
