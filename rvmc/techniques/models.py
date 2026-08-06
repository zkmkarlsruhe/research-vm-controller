"""The frozen model for one revival technique — data only, imports NO yaml.

A *technique* is a named, reusable recipe the rvmc agent can choose from when it hits a specific
revival problem (a dead endpoint, a missing runtime, a GUI it can't drive…). The catalog
(``technique-catalog.yaml``) is the single source of truth; ``catalog.py`` loads it into these
models. Mirrors artwork-autopsy's ``CatalogModule`` (generic engine + per-domain data), but scoped to
revival GUIDANCE rather than byte-detection.

Every field defaults, so a sparse YAML entry is valid; ``frozen=True`` makes a technique immutable
and hashable. Step/caveat lists ride as opaque ``dict`` records — the loader does not enforce their
inner shape, the agent (or a test) interprets them.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class Technique(BaseModel):
    """One revival technique the agent can select and follow."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    #: synonyms an agent/human might name the problem by — a lightweight selection aid.
    aliases: list[str] = Field(default_factory=list)
    #: WHEN to reach for this — the selection guidance shown in the agent's technique index.
    when_to_use: str = ""
    #: WHAT problem it addresses (the symptom / failure mode).
    problem: str = ""
    #: the rvmc capabilities (tool names) this technique drives — so the agent knows what to call.
    tools: list[str] = Field(default_factory=list)
    #: ordered steps; opaque ``{order, action, detail}``-shaped dicts (loader doesn't enforce keys).
    steps: list[dict[str, object]] = Field(default_factory=list)
    #: fidelity / risk notes; opaque ``{risk, ...}``-shaped dicts.
    caveats: list[dict[str, object]] = Field(default_factory=list)
    #: free-text imperative guidance — injected VERBATIM into the agent when it picks this technique.
    guidance: str = ""
    #: disambiguation / references (free text).
    notes: str = ""

    def index_line(self) -> str:
        """One compact line for the agent's technique menu: ``id — when_to_use``."""
        return f"{self.id} — {self.when_to_use or self.name}"

    def as_recipe(self) -> dict[str, object]:
        """The full recipe the ``revival_technique`` tool returns for a chosen id."""
        return {
            "id": self.id,
            "name": self.name,
            "when_to_use": self.when_to_use,
            "problem": self.problem,
            "tools": self.tools,
            "steps": self.steps,
            "caveats": self.caveats,
            "guidance": self.guidance,
            "notes": self.notes,
        }
