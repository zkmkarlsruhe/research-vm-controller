"""A project id becomes Docker/Traefik/group names, so it must be a safe slug.

Regression for the "Internet art and Ecosystems" bug: a space (or other special char) in the
project id produced invalid Docker container / Traefik service names and silently broke the
project's routers (`invalid character " " in host name` at the edge). The provisioner — the one
path every create (REST, MCP tool, CLI) runs through — must reject it before any step runs.
"""

from __future__ import annotations

import pytest

from rvmc.provision import ProjectProvisioner, _validate_pid


@pytest.mark.parametrize(
    "bad",
    [
        "Internet art and Ecosystems",  # the real broken project
        "internet test",
        "a b",
        "a/b",
        "..",
        "-lead",
        "",
        "x" * 51,  # too long
        "space ",
    ],
)
def test_non_slug_id_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        _validate_pid(bad)
    # ensure() validates first: an uninitialised provisioner never reaches a step.
    with pytest.raises(ValueError):
        ProjectProvisioner.__new__(ProjectProvisioner).ensure(bad)


@pytest.mark.parametrize(
    "ok",
    ["demo-cycle", "web3d-vrml", "demo", "gc", "isoa", "1", "project_1", "MyProj-2"],
)
def test_slug_id_accepted(ok: str) -> None:
    assert _validate_pid(ok) == ok
