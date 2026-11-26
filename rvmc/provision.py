"""Idempotent project provisioner — make a project *fully correct* in one op.

"Setting up a project" needs FIVE subsystems wired together (plus the artwork
drive, step 0 — the project's on-disk home per research/68):

  0. **drive**      — the per-artwork drive skeleton (``<drives_root>/<pid>/`` with
     ``artwork/ unpacked/ helpers/ analysis/ work/ exhibition/`` + ``drive.yaml``).
  1. **registry**   — the project record exists + its Authentik groups are set.
  2. **authentik**  — ``proj-<pid>`` / ``proj-<pid>-admin`` groups + a forward-auth
     proxy provider + Application bound to those groups + outpost attach (so the
     per-project ``/project_<pid>/code|wbc/`` routes authorise).
  3. **owui**       — the project's ``/mcp/<pid>`` tool-server is registered in OWUI
     so the chat agent sees the project's VM tools.
  4. **wbc**        — (optional) the per-project wayback-cache proxy instance.
  5. **members**    — each requested member is in ``proj-<pid>`` (+ ``rvmc-users``,
     + ``proj-<pid>-admin`` if admin) AND their OWUI UI role is synced.

Historically the entry points each did a DISJOINT subset (CLI = registry only; the
REST create = registry + best-effort owui/wbc with NO Authentik; Authentik happened
only lazily on the first ``code/start``), so a project could sit half-provisioned with
no visibility into what was missing.

:class:`ProjectProvisioner` collapses all five into ONE idempotent ``ensure()`` that
runs/verifies every step and returns a structured :class:`ProvisionReport` — it never
silently swallows a failure (each step's outcome is recorded), and it degrades
gracefully: registry + OWUI + groups + membership all work WITHOUT the Authentik
"flows" prerequisite (which only the proxy-app routing needs), so a box that hasn't
seeded ``default-provider-authorization-implicit-consent`` /
``default-provider-invalidation-flow`` still provisions a usable project and the
report surfaces ``authentik: flows-not-found`` rather than hiding it.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .auth import project_admin_group, project_group

log = logging.getLogger(__name__)

# A project id is interpolated verbatim into a Docker compose project + container names
# (project_<pid> / code-project_<pid> / wbc-project_<pid>), a Docker network (proj_<pid>), a
# Traefik router/service + path prefix, and an Authentik group (proj-<pid>). A space or special
# char produces invalid Docker/Traefik names and silently breaks the project's routers (the
# "Internet art and Ecosystems" bug — the compose up fails and the edge logs
# `invalid character " " in host name`). Reject a non-slug id here, the one place every
# create (REST, MCP tool, CLI) passes through, instead of emitting a half-broken stack.
_PID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,49}")


def _validate_pid(v: str) -> str:
    if not _PID_RE.fullmatch(v or ""):
        raise ValueError(
            "project id must be a slug (1-50 chars of A-Z a-z 0-9 _ - , starting alphanumeric; "
            "no spaces or special characters — it becomes a Docker/Traefik/group name)"
        )
    return v


@dataclass
class MemberSpec:
    """One member to ensure into a project."""

    username: str = ""
    email: str = ""
    name: str = ""
    admin: bool = False


@dataclass
class ProvisionReport:
    """Structured, per-step outcome of :meth:`ProjectProvisioner.ensure`.

    ``created`` is True only when the registry record was created on THIS call (so a
    repeat ``ensure`` of the same project reports ``created: False``). ``steps`` carries
    each subsystem's result verbatim (never flattened to a bool) so a half-provisioned
    project is fully visible; ``errors`` collects hard failures (a step raising), while
    soft/expected partials (e.g. Authentik ``flows-not-found``) live in ``steps`` and
    do NOT populate ``errors`` — the project is still usable."""

    project_id: str
    created: bool = False
    steps: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "project_id": self.project_id,
            "created": self.created,
            "steps": self.steps,
            "errors": self.errors,
        }


class ProjectProvisioner:
    """Idempotent, multi-subsystem project setup. One instance per controller is fine;
    it is stateless beyond the controller it wraps."""

    def __init__(self, ctl) -> None:
        self.ctl = ctl
        self.cfg = ctl.config
        #: Set by the API layer to mount /mcp/<pid> for a project created while the app runs
        #: (the ASGI mounts are an api.py concern, but this is the one place every in-process
        #: create — REST, MCP tool, admin reconcile — passes through). None outside the app,
        #: e.g. in the CLI, where there is no server to mount anything on.
        self.on_project_created: Callable[[str], None] | None = None

    # --- helpers ----------------------------------------------------------
    def _authentik_client(self):
        from .authentik import AuthentikClient

        return AuthentikClient(
            base=getattr(self.cfg, "authentik_url", "") or "",
            token=getattr(self.cfg, "authentik_token", "") or "",
            host=getattr(self.cfg, "authentik_host", "") or "",
        )

    def _external_host(self) -> str:
        eh = getattr(self.cfg, "authentik_external_host", "") or ""
        return eh or f"https://app.{getattr(self.cfg, 'stack_domain', 'vmctl.local')}"

    # --- the one idempotent op -------------------------------------------
    def ensure(
        self,
        pid: str,
        *,
        groups: list[str] | None = None,
        members: list[MemberSpec] | None = None,
        wbc: bool | None = None,
        by: str = "system",
    ) -> ProvisionReport:
        """Make project ``pid`` fully correct, idempotently.

        :param groups: registry Authentik groups granted access. On a NEW project these
            seed ``Project.groups``; on an existing one they RECONCILE (set) it.
        :param members: members to ensure into the project (Authentik group membership +
            OWUI role sync).
        :param wbc: True to ensure the wbc proxy; None = follow the stack-wide auto-enable
            default; False = skip.
        :param by: audit actor.
        """
        _validate_pid(pid)
        groups = list(groups or [])
        members = list(members or [])
        report = ProvisionReport(project_id=pid)

        # 0) drive: the artwork's on-disk home (research/68). Pure filesystem +
        #    idempotent, so it runs first — everything else spawns from it.
        report.steps["drive"] = self._step_drive(pid, report)

        # 1) registry: create if missing, else reconcile groups.
        report.created = self._step_registry(pid, groups, report)
        # Abort BEFORE any side-effecting step if the registry step failed: without the
        # project record, provisioning Authentik groups / the OWUI tool-server / wbc /
        # member grants would strew cross-system state for a project that does not exist.
        if not report.steps.get("registry", {}).get("ok", False):
            return report
        self._record_drive_path(pid, report)

        # 1b) MCP: make sure this project's /mcp/<pid> endpoint exists. Without it the OWUI
        #     tool-server registered in step 3 points at a 404 and the project's chat has no
        #     tools until the next restart. Idempotent, and a no-op for an existing mount.
        if self.on_project_created is not None:
            try:
                self.on_project_created(pid)
            except Exception as e:  # never fail provisioning over the mount
                report.errors.append(f"mcp-mount: {e}")

        # 2) authentik: groups + proxy app/provider + outpost (degrades on flows-not-found)
        ak = self._authentik_client()
        report.steps["authentik"] = self._step_authentik(ak, pid, report)

        # 3) owui: register the /mcp/<pid> tool-server (no restart yet — batched to the end)
        owui_changed = self._step_owui(pid, report)

        # 4) wbc: enable if requested / auto.
        report.steps["wbc"] = self._step_wbc(pid, wbc, report)

        # 5) members: group membership per member, then ONE owui role-sync.
        report.steps["members"] = self._step_members(ak, pid, members, report)

        # Restart OWUI ONCE at the end if any owui-touching step changed something
        # (tool-server registration and/or member role changes), so a freshly provisioned
        # project's chat tools + member roles are live without a manual reload.
        if owui_changed or report.steps["members"].get("changed"):
            self._step_owui_restart(report)

        return report

    # --- individual steps -------------------------------------------------
    def _step_drive(self, pid: str, report: ProvisionReport) -> dict:
        """Ensure the artwork drive skeleton (research/68): all subdirs + a
        ``drive.yaml`` manifest. An existing manifest is never touched, so re-runs
        are safe on a live project."""
        try:
            from vmctl_core.drive import ArtworkDrive

            existed = ArtworkDrive(self.ctl.drives_root / pid).exists
            d = ArtworkDrive.create(self.ctl.drives_root, pid)
            return {"ok": True, "action": "exists" if existed else "created", "path": str(d.path)}
        except Exception as e:
            report.steps.setdefault("drive", {})
            report.errors.append(f"drive: {e}")
            return {"ok": False, "error": str(e)}

    def _record_drive_path(self, pid: str, report: ProvisionReport) -> None:
        """Stamp the drive path onto the registry record (durable pointer; a registry
        is rebuildable by scanning drives_root). Needs the registry step done first."""
        try:
            p = self.ctl.registry.projects.get(pid)
            dpath = (report.steps.get("drive") or {}).get("path") or ""
            if p is not None and dpath and p.drive_path != dpath:
                self.ctl.registry.set_project_drive_path(pid, dpath)
        except Exception as e:
            report.errors.append(f"drive-path: {e}")

    def _step_registry(self, pid: str, groups: list[str], report: ProvisionReport) -> bool:
        """Create the project (returns created=True) or reconcile its groups. Never
        swallows: a failure is recorded in steps + errors and re-checked next time.

        No explicit groups → seed the CONVENTION member group ``proj-<pid>`` so the
        registry mirrors what Authentik creates anyway; a stored ``groups: []`` reads
        as "nobody has access" and already burned us once (auth + BYO-AI key lookup)."""
        from .auth import project_group

        groups = groups or [project_group(pid)]
        reg = self.ctl.registry
        try:
            if pid in reg.projects:
                if groups and set(reg.projects[pid].groups) != set(groups):
                    reg.set_project_groups(pid, groups)
                    report.steps["registry"] = {
                        "ok": True,
                        "action": "reconciled-groups",
                        "groups": groups,
                    }
                else:
                    report.steps["registry"] = {
                        "ok": True,
                        "action": "exists",
                        "groups": list(reg.projects[pid].groups),
                    }
                return False
            p = reg.create_project(pid, groups=groups)
            report.steps["registry"] = {"ok": True, "action": "created", "groups": p.groups}
            return True
        except Exception as e:
            report.steps["registry"] = {"ok": False, "error": str(e)}
            report.errors.append(f"registry: {e}")
            return False

    def _step_authentik(self, ak, pid: str, report: ProvisionReport) -> dict:
        """Provision the project's Authentik forward-auth. ``ensure_project_access`` is
        itself best-effort + idempotent and returns ``{ok, reason}``; we record it
        verbatim. ``flows-not-found`` / ``authentik-not-configured`` are EXPECTED partials
        (the rest of the project still works), so they do NOT populate report.errors."""
        if not ak.configured:
            return {"ok": False, "reason": "authentik-not-configured"}
        try:
            res = ak.ensure_project_access(pid, external_host=self._external_host())
            if not res.get("ok") and res.get("reason") not in (
                "flows-not-found",
                "authentik-not-configured",
            ):
                # a genuine failure (group/provider/app create error) — surface it loudly.
                report.errors.append(f"authentik: {res.get('reason')}")
            return res
        except Exception as e:
            report.errors.append(f"authentik: {e}")
            return {"ok": False, "reason": "error", "detail": str(e)}

    def _step_owui(self, pid: str, report: ProvisionReport) -> bool:
        """Register the project's /mcp/<pid> tool-server in OWUI (no restart here — the
        single restart is batched to the end of ensure()). Returns whether it registered
        OK (so the caller knows a restart is warranted)."""
        try:
            res = self.ctl.owui.register_project(pid, restart=False)
            report.steps["owui"] = res
            return bool(res.get("ok"))
        except Exception as e:
            report.steps["owui"] = {"ok": False, "error": str(e)}
            report.errors.append(f"owui: {e}")
            return False

    def _step_wbc(self, pid: str, wbc: bool | None, report: ProvisionReport) -> dict:
        """Enable the wbc proxy if explicitly requested, or — when ``wbc`` is None — if
        the stack-wide auto-enable is on. Best-effort: a wbc failure (image not built) is
        recorded but never treated as a hard error (mirrors the existing create path)."""
        want = wbc
        if want is None:
            try:
                want = self.ctl.wbc_auto_enable_on()
            except Exception:
                want = False
        if not want:
            return {"ok": True, "action": "skipped"}
        try:
            return self.ctl.wbc_enable(pid)
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def _step_members(
        self, ak, pid: str, members: list[MemberSpec], report: ProvisionReport
    ) -> dict:
        """Add each member to ``proj-<pid>`` (+ ``rvmc-users``, + admin group if admin),
        then sync OWUI roles ONCE. ``changed`` signals the batched restart is warranted."""
        out: dict = {"results": [], "changed": False}
        if not members:
            return out
        if not ak.configured:
            out["error"] = "authentik-not-configured"
            return out
        any_ok = False
        for m in members:
            uname = m.username or (m.email.split("@", 1)[0] if m.email else "")
            if not uname:
                out["results"].append({"ok": False, "reason": "no-username-or-email"})
                continue
            gnames = [project_group(pid), "rvmc-users"]
            if m.admin:
                gnames.append(project_admin_group(pid))
            try:
                r = ak.add_user_to_groups(gnames, username=uname, email=m.email, name=m.name)
            except Exception as e:
                r = {"ok": False, "reason": "error", "detail": str(e), "username": uname}
            out["results"].append(r)
            any_ok = any_ok or bool(r.get("ok"))
            if not r.get("ok"):
                report.errors.append(f"member {uname}: {r.get('reason') or r.get('detail')}")
        # one role-sync for the batch (OWUI reads role per-request; sync flips pending->user)
        if any_ok:
            try:
                from . import owui_promote

                sync = owui_promote.sync_roles(self.cfg)
                out["owui_sync"] = sync
                out["changed"] = bool(sync.get("changed"))
            except Exception as e:
                out["owui_sync"] = {"ok": False, "error": str(e)}
        return out

    def _step_owui_restart(self, report: ProvisionReport) -> None:
        """The single OWUI restart for the whole ensure() — re-register the project's
        tool-server WITH restart=True so the chat surface reloads exactly once."""
        try:
            self.ctl.owui.register_project(report.project_id, restart=True)
            report.steps.setdefault("owui", {})
            if isinstance(report.steps.get("owui"), dict):
                report.steps["owui"]["restarted"] = True
        except Exception as e:
            report.errors.append(f"owui-restart: {e}")

    # --- read-only status (for the visibility endpoint) -------------------
    def status(self, pid: str) -> dict:
        """Which provisioning steps are done/missing for ``pid`` — makes a
        half-provisioned project visible. Read-only; safe to call any time."""
        reg = self.ctl.registry
        out: dict = {"project_id": pid}

        # drive (research/68): skeleton present + which stage the artwork is in
        try:
            from vmctl_core.drive import ArtworkDrive

            d = ArtworkDrive(self.ctl.drives_root / pid)
            out["drive"] = {
                "exists": d.exists,
                "path": str(d.path),
                "stage": d.load().stage if d.exists else None,
            }
        except Exception as e:
            out["drive"] = {"exists": False, "error": str(e)}

        # registry
        proj = reg.projects.get(pid)
        out["registry"] = {
            "exists": proj is not None,
            "groups": list(proj.groups) if proj else [],
            "drive_path": proj.drive_path if proj else "",
        }

        # authentik: groups + proxy app present?
        ak = self._authentik_client()
        ak_status: dict = {"configured": ak.configured}
        if ak.configured:
            import urllib.parse as _u

            try:
                mg = ak.first("/api/v3/core/groups/?name=" + _u.quote(project_group(pid)))
                ag = ak.first("/api/v3/core/groups/?name=" + _u.quote(project_admin_group(pid)))
                app = ak.first(
                    "/api/v3/core/applications/?superuser_full_list=true&slug="
                    + _u.quote(f"proj-{pid}")
                )
                authz, inval = ak._flows()
                ak_status.update(
                    {
                        "member_group": bool(mg),
                        "admin_group": bool(ag),
                        "proxy_app": bool(app),
                        "flows_present": bool(authz and inval),
                    }
                )
                if not (authz and inval):
                    ak_status["reason"] = "flows-not-found"
            except Exception as e:
                ak_status["error"] = str(e)
        out["authentik"] = ak_status

        # owui: connection present?
        out["owui"] = self._owui_status(pid)

        # wbc
        try:
            out["wbc"] = self.ctl.wbc_status(pid)
        except Exception as e:
            out["wbc"] = {"enabled": False, "error": str(e)}

        # members (from Authentik)
        try:
            out["members"] = self.ctl.project_members(pid)
        except Exception as e:
            out["members"] = {"members": [], "admins": [], "error": str(e)}

        return out

    def _owui_status(self, pid: str) -> dict:
        """Is the project's /mcp/<pid> tool-server registered in OWUI's config row?
        Reads the in-container sqlite directly (same pattern as OwuiRegistrar)."""
        import shlex
        import subprocess

        tid = f"VMCTL_{pid.upper()}"
        code = (
            "import sqlite3, json\n"
            "c = sqlite3.connect('/app/backend/data/webui.db')\n"
            "row = c.execute('SELECT data FROM config ORDER BY updated_at DESC LIMIT 1').fetchone()\n"
            "cfg = json.loads(row[0]) if row else {}\n"
            "ts = cfg.get('tool_server', {}).get('connections', [])\n"
            "ids = [t.get('info', {}).get('id') for t in ts]\n"
            f"print('OWUI_CONN', json.dumps({{'registered': {tid!r} in ids, 'all': ids}}))\n"
        )
        try:
            docker = shlex.split(self.cfg.docker_cmd)
            r = subprocess.run(
                [*docker, "ps", "--filter", "name=open-webui", "--format", "{{.Names}}"],
                capture_output=True,
                text=True,
            )
            names = [n for n in r.stdout.split() if n]
            if not names:
                return {"registered": False, "error": "open-webui container not running"}
            rr = subprocess.run(
                [*docker, "exec", "-i", names[0], "python3", "-c", code],
                capture_output=True,
                text=True,
                timeout=60,
            )
            out = (rr.stdout + rr.stderr).strip()
            for line in out.splitlines():
                if line.startswith("OWUI_CONN "):
                    import json as _j

                    return _j.loads(line.split("OWUI_CONN ", 1)[1])
            return {"registered": False, "detail": out[-200:]}
        except Exception as e:
            return {"registered": False, "error": str(e)}
