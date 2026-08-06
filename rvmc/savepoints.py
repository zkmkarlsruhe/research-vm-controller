"""Git save-points over the drive workspace (PLAN §9; backlog #1, now built).

"I think that's it" → one commit of the project's WORKSPACE — ``work/plugin/``,
``work/notes/``, ``analysis/`` and ``drive.yaml`` — in a git repo living at the
drive root. Deliberately NOT versioned (``.gitignore``): ``artwork/`` (immutable,
big), ``unpacked/`` (derived), ``helpers/`` (binaries; drive.yaml carries the
refs), ``work/{uploads,datalink,captures,archive}/`` (data, not work) and
``exhibition/`` (bundles are already checksummed artifacts).

Per the PLAN §9 decision, a save-point also records the CURRENT VM snapshot ids
of the project's instances into ``.savepoint.json`` (committed), so code state
and VM state stay cross-referenced — but **VM revert stays a separate, explicit
action**; restoring a save-point only touches the workspace files.

Promotion (research/29 §5) auto-creates a save-point and stamps its commit hash
into the bundle's PROVENANCE — a bundle is always traceable to an exact,
reproducible workspace state.
"""

from __future__ import annotations

import json
import logging
import subprocess
import time

log = logging.getLogger(__name__)

_GITIGNORE = """\
artwork/
unpacked/
helpers/
exhibition/
work/uploads/
work/datalink/
work/captures/
work/archive/
"""

# commits need an identity; the audit log carries the real actor
_GIT_ID = ["-c", "user.name=rvmc", "-c", "user.email=rvmc@vmctl.local"]


class SavePoints:
    def __init__(self, ctl) -> None:
        self.ctl = ctl

    def _git(self, pid: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        drive = self.ctl.drive(pid)
        p = subprocess.run(
            ["git", "-C", str(drive.path), *_GIT_ID, *args], capture_output=True, text=True
        )
        if check and p.returncode != 0:
            raise RuntimeError(f"git {args[0]}: {p.stderr.strip() or p.stdout.strip()}")
        return p

    def _ensure_repo(self, pid: str) -> None:
        drive = self.ctl.drive(pid)
        if not drive.exists:
            raise KeyError(f"no drive for project {pid!r}")
        if not (drive.path / ".git").exists():
            self._git(pid, "init", "-q", "-b", "main")
        gi = drive.path / ".gitignore"
        if not gi.exists():
            gi.write_text(_GITIGNORE)

    # --- create -------------------------------------------------------------
    def create(self, pid: str, label: str = "", *, by: str = "system") -> dict:
        """Commit the workspace; returns {commit, label, clean} — ``clean`` True
        when nothing changed since the last save-point (no new commit made)."""
        self._ensure_repo(pid)
        drive = self.ctl.drive(pid)

        # clean check FIRST (before stamping .savepoint.json, whose timestamp would
        # make every call look dirty): anything staged-able beyond the stamp file?
        self._git(pid, "add", "-A")
        dirty = [
            line
            for line in self._git(pid, "status", "--porcelain").stdout.splitlines()
            if line.strip() and not line.endswith(".savepoint.json")
        ]
        if not dirty and self.head(pid):
            return {"commit": self.head(pid), "label": label or "save-point", "clean": True}

        # cross-reference the VM axis: current snapshot list per instance
        instances: dict = {}
        for inst in self.ctl.registry.list_instances(pid):
            try:
                _, be = self.ctl._be(inst.id)
                snaps = be.snapshot_list()
            except Exception:
                snaps = []
            instances[inst.id] = {
                "base_id": inst.base_id,
                "snapshots": snaps,
                "current": snaps[-1] if snaps else "",
            }
        (drive.path / ".savepoint.json").write_text(
            json.dumps(
                {
                    "label": label,
                    "by": by,
                    "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "instances": instances,
                },
                indent=2,
            )
        )

        self._git(pid, "add", "-A")
        msg = label or "save-point"
        p = self._git(pid, "commit", "-q", "-m", msg, check=False)
        if p.returncode != 0:
            if "nothing to commit" in (p.stdout + p.stderr):
                return {"commit": self.head(pid), "label": msg, "clean": True}
            raise RuntimeError(f"git commit: {p.stderr.strip() or p.stdout.strip()}")
        commit = self.head(pid)
        self.ctl._audit(by, "savepoint", pid, commit=commit, label=msg)
        return {"commit": commit, "label": msg, "clean": False}

    # --- read -------------------------------------------------------------------
    def head(self, pid: str) -> str:
        p = self._git(pid, "rev-parse", "HEAD", check=False)
        return p.stdout.strip() if p.returncode == 0 else ""

    def list(self, pid: str) -> list[dict]:
        drive = self.ctl.drive(pid)
        if not (drive.path / ".git").exists():
            return []
        p = self._git(
            pid, "log", "--pretty=format:%H%x00%ad%x00%s", "--date=iso-strict", check=False
        )
        out = []
        for line in p.stdout.splitlines():
            commit, _, rest = line.partition("\0")
            at, _, label = rest.partition("\0")
            out.append({"commit": commit, "at": at, "label": label})
        return out

    # --- restore ------------------------------------------------------------------
    def restore(self, pid: str, commit: str, *, by: str = "system") -> dict:
        """Restore the WORKSPACE (work/plugin, work/notes, analysis, drive.yaml) from
        a save-point. VM state is untouched — revert a snapshot explicitly if wanted
        (the save-point's .savepoint.json says which one it was)."""
        self._ensure_repo(pid)
        # auto-safety-net: commit whatever is there first so nothing is ever lost
        pre = self.create(pid, f"pre-restore of {commit[:9]}", by=by)
        # "." = every tracked path (the ignores already scope tracking to the
        # workspace set); untracked new files are left in place.
        self._git(pid, "checkout", commit, "--", ".")
        # ...but `git checkout <commit> -- .` only rewrites paths that EXIST in <commit>;
        # a file added AFTER the save-point is tracked-now yet absent there, so checkout
        # leaves it in place → a non-faithful restore. Remove those extras so the workspace
        # matches the save-point's tree exactly. Scoped to git-tracked paths only (the
        # .gitignore keeps artwork/unpacked/helpers/data dirs out of tracking entirely).
        in_savepoint = {
            ln
            for ln in self._git(pid, "ls-tree", "-r", "--name-only", commit).stdout.splitlines()
            if ln
        }
        tracked_now = {ln for ln in self._git(pid, "ls-files").stdout.splitlines() if ln}
        extra = sorted(tracked_now - in_savepoint)
        if extra:
            self._git(pid, "rm", "-q", "-f", "--", *extra)
        self._git(pid, "add", "-A")
        self._git(pid, "commit", "-q", "-m", f"restore {commit[:9]}", check=False)
        self.ctl._audit(by, "savepoint_restore", pid, commit=commit)
        return {"restored": commit, "safety_net": pre["commit"], "head": self.head(pid)}
