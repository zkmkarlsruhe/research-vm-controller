"""Workbench base catalog, including artwork ownership of preserved work disks."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field
from vmctl_core.catalog import BaseImage as CoreBaseImage


class BaseImage(CoreBaseImage):
    kind: Literal["golden", "work"] = "golden"
    artwork: str | None = None


class Catalog(BaseModel):
    bases: list[BaseImage] = Field(default_factory=list)

    def get(self, base_id: str) -> BaseImage:
        for base in self.bases:
            if base.id == base_id:
                return base
        raise KeyError(f"base image {base_id!r} not in catalog")


def _read(path: Path) -> Catalog:
    return Catalog.model_validate(yaml.safe_load(path.read_text()) or {})


def work_catalog_files(work_dir: str | Path | None) -> list[Path]:
    """The ``*.yaml`` files of the work catalog dir, sorted; none when unset or missing."""
    if not work_dir or not Path(work_dir).is_dir():
        return []
    return sorted(p for p in Path(work_dir).glob("*.yaml") if p.is_file())


def load_catalog(path: str | Path, work_dir: str | Path | None = None) -> Catalog:
    """The repo catalog plus every work catalog in ``work_dir``.

    Work bases live outside git (one file per artwork). Relative paths resolve against the main
    catalog's directory everywhere in the controller, so a work catalog must use absolute paths.
    """
    catalog = _read(Path(path))
    origin = {base.id: Path(path) for base in catalog.bases}
    for extra in work_catalog_files(work_dir):
        for base in _read(extra).bases:
            if base.id in origin:
                raise ValueError(
                    f"base {base.id!r} in {extra} is already defined in {origin[base.id]}"
                )
            if not Path(base.path).is_absolute():
                raise ValueError(
                    f"base {base.id!r} in {extra}: path must be absolute in a work catalog"
                )
            origin[base.id] = extra
            catalog.bases.append(base)
    return catalog
