"""Revival technique library — the data-driven playbook the rvmc agent chooses from.

The agent sees a compact INDEX of techniques in its system prompt and pulls a full recipe on demand
via the ``revival_technique`` capability. Techniques live in ``technique-catalog.yaml`` (data);
``catalog.py`` loads them; ``models.py`` is the frozen model.
"""

from rvmc.techniques.catalog import (
    get_technique,
    index_prose,
    load_techniques,
    technique_index,
)
from rvmc.techniques.models import Technique

__all__ = [
    "Technique",
    "get_technique",
    "index_prose",
    "load_techniques",
    "technique_index",
]
