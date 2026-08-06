"""Tests for the docker-cleanup janitor (research/59 — pillar #2).

Verifies the classifier in ResearchController.docker_cleanup WITHOUT a real docker:
``subprocess.run`` is monkeypatched to replay canned `docker …` output, and the
registry is stubbed with a single live project. We assert that:

  * a per-project container whose pid is NOT in the registry is classified an ORPHAN;
  * a live project's container is KEPT;
  * the live-stack compose projects (vmctl / pm), *helper*/*mac9* siblings, named data
    volumes, and not-ours containers are all SKIPPED (the keep-list);
  * a too-young orphan (younger than min-age) is SKIPPED, not reaped;
  * dry_run=True removes NOTHING (no rm/prune ever shells out) yet returns the SAME
    orphan plan as a live run would target.
"""

from __future__ import annotations

import subprocess
import types
from datetime import UTC, datetime, timedelta

import pytest

from rvmc.controller import ResearchController

# --- canned docker state -------------------------------------------------------
_OLD = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000000000Z")
_YOUNG = (datetime.now(UTC) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.000000000Z")
_OLD_PS = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S +0000 UTC")

# name -> (compose-project label, created-ts for `ps`, created-ts for `inspect`)
_CONTAINERS = {
    # ORPHAN: per-project container, pid 99 not in the registry, old enough.
    "code-project_99": ("project_99", _OLD_PS, _OLD),
    "wbc-project_99": ("project_99", _OLD_PS, _OLD),
    "wbc-redis-project_99": ("project_99", _OLD_PS, _OLD),
    # KEPT: live project pid 1.
    "code-project_1": ("project_1", _OLD_PS, _OLD),
    # SKIP: live stack (keep-projects).
    "vmctl-traefik-1": ("vmctl", _OLD_PS, _OLD),
    "pm-portainer-1": ("pm", _OLD_PS, _OLD),
    # SKIP: protected sibling builds.
    "mac9-helper-xyz": ("project_77", _OLD_PS, _OLD),
    "some-helper": ("", _OLD_PS, _OLD),
    # SKIP: not one of ours (no project_<pid> naming).
    "random-thing": ("", _OLD_PS, _OLD),
    # SKIP: orphan-by-pid but too young to reap.
    "code-project_42": ("project_42", _OLD_PS, _YOUNG),
}

_NETWORKS = ["proj_99", "proj_1", "vmctl_default", "bridge", "proj_42"]
_VOLUMES = [
    "code_99_config",
    "wbc_99_redis",  # orphan per-project config vols
    "code_1_config",  # live project — keep
    "vmctl_pgdata",
    "pm_minio",  # named DATA volumes — never match the pattern
    "a" * 64,  # anon dangling volume (hex64)
    "code_42_config",  # too-young orphan's vol still matches by pid…
]


def _fake_run(args, **kwargs):
    """Replay `docker …` invocations. Records every mutating call so the test can assert
    dry-run shells out for NOTHING destructive."""
    # args == [*docker_cmd, <subcommand>, ...]; find where the docker verb starts.
    a = list(args)
    # strip the docker_cmd prefix (e.g. "docker" or "sudo -n docker")
    while a and a[0] in ("sudo", "-n", "docker"):
        a.pop(0)
    verb = a[0] if a else ""
    out = ""

    if verb == "ps":
        rows = []
        for i, (name, (comp, ps_ts, _)) in enumerate(_CONTAINERS.items()):
            cid = f"{i:064x}"
            rows.append(f"{cid}\t{name}\t{ps_ts}\t{comp}")
        out = "\n".join(rows)
    elif verb == "inspect":
        # `inspect -f {{.Created}} <cid>` — map the cid index back to a container ts.
        cid = a[-1]
        try:
            idx = int(cid, 16)
            name = list(_CONTAINERS)[idx]
            out = _CONTAINERS[name][2]
        except (ValueError, IndexError):
            out = ""
    elif verb == "network" and a[1] == "ls":
        out = "\n".join(_NETWORKS)
    elif verb == "volume" and a[1] == "ls":
        # "a"*64 = the anon dangling volume
        out = "a" * 64 if "dangling=true" in a else "\n".join(_VOLUMES)
    elif verb == "images":
        out = ""  # no dangling images in this fixture
    else:
        # rm / network rm / volume rm / *prune / network disconnect — MUTATING.
        _fake_run.mutations.append(tuple(a))
        out = ""
    return types.SimpleNamespace(returncode=0, stdout=out, stderr="")


_fake_run.mutations = []


class _StubProject:
    def __init__(self, pid):
        self.id = pid


@pytest.fixture
def ctl(monkeypatch, tmp_path):
    monkeypatch.setenv("RVMC_STATE_DIR", str(tmp_path / "state"))
    c = ResearchController()
    # one live project: pid "1". (pid 99/42/77 are NOT registered → orphans/skips)
    monkeypatch.setattr(c, "list_projects", lambda: [_StubProject("1")])
    # don't shell out to a real docker; a stable traefik name for disconnect calls.
    c.spawner.docker = ["docker"]
    c.spawner.traefik_container = "vmctl-traefik-1"
    monkeypatch.setattr(subprocess, "run", _fake_run)
    _fake_run.mutations.clear()
    return c


def test_dry_run_classifies_orphan_vs_keeplist(ctl):
    res = ctl.docker_cleanup(dry_run=True)
    assert res["dry_run"] is True

    orphan_names = {c["name"] for c in res["containers"]["orphans"]}
    assert orphan_names == {"code-project_99", "wbc-project_99", "wbc-redis-project_99"}
    assert res["containers"]["orphan_pids"] == ["99"]

    kept = {c["name"] for c in res["containers"]["kept"]}
    assert kept == {"code-project_1"}

    skipped = {c["name"]: c["why"] for c in res["containers"]["skipped"]}
    assert skipped["vmctl-traefik-1"] == "keep-project"
    assert skipped["pm-portainer-1"] == "keep-project"
    assert skipped["mac9-helper-xyz"] == "protected-name"
    assert skipped["some-helper"] == "protected-name"
    assert skipped["random-thing"] == "not-ours"
    assert skipped["code-project_42"].startswith("too-young")

    # networks: only proj_99 is an orphan (proj_1 live; proj_42 too-young's pid still
    # appears as an orphan net — the container guard is age-based, the net is pid-based,
    # which is fine: the net is harmless to drop once empty. Assert proj_99 present, the
    # live proj_1 and the stack net absent.)
    assert "proj_99" in res["networks"]["orphans"]
    assert "proj_1" not in res["networks"]["orphans"]
    assert "vmctl_default" not in res["networks"]["orphans"]
    assert "bridge" not in res["networks"]["orphans"]

    # volumes: orphan per-project config vols only; named DATA vols never match.
    vols = set(res["volumes"]["orphans"])
    assert "code_99_config" in vols and "wbc_99_redis" in vols
    assert "code_1_config" not in vols  # live project
    assert "vmctl_pgdata" not in vols  # named data volume
    assert "pm_minio" not in vols  # named data volume
    assert ("a" * 64) not in vols  # anon — handled by prune path, not here

    # dry-run must NOT have shelled out to ANY mutating docker verb.
    assert _fake_run.mutations == [], f"dry-run mutated: {_fake_run.mutations}"


def test_live_run_reaps_the_orphan(ctl):
    res = ctl.docker_cleanup(dry_run=False)
    assert res["dry_run"] is False
    # the same orphan plan, now actually executed: rm -f on the 3 orphan containers.
    rm_calls = [m for m in _fake_run.mutations if m[0] == "rm"]
    assert len(rm_calls) == 3
    # the orphan network proj_99 is removed (after a best-effort traefik disconnect).
    assert any(m[:2] == ("network", "rm") and "proj_99" in m for m in _fake_run.mutations)
    # the orphan config volumes are removed.
    vol_rms = [m for m in _fake_run.mutations if m[:2] == ("volume", "rm")]
    removed_vols = {m[-1] for m in vol_rms}
    assert "code_99_config" in removed_vols and "wbc_99_redis" in removed_vols
    assert "vmctl_pgdata" not in removed_vols  # never touch named data volumes


def test_dry_run_and_live_target_the_same_orphans(ctl):
    dry = ctl.docker_cleanup(dry_run=True)
    _fake_run.mutations.clear()
    live = ctl.docker_cleanup(dry_run=False)
    assert dry["containers"]["orphan_pids"] == live["containers"]["orphan_pids"]
    assert {c["name"] for c in dry["containers"]["orphans"]} == {
        c["name"] for c in live["containers"]["orphans"]
    }
    assert dry["networks"]["orphans"] == live["networks"]["orphans"]
    assert dry["volumes"]["orphans"] == live["volumes"]["orphans"]
