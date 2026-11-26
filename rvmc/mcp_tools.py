"""MCP tool surface, as a project-scopable factory.

`build_mcp(ctl, pid=None)` returns a FastMCP exposing the controller's capabilities.
When `pid` is set, every instance-scoped tool validates the target VM belongs to that
project (cross-project ids are rejected at the source) and `list_instances`/`start_vm`
are bound to it — so a per-project endpoint `/mcp/<pid>` only ever sees that project's
VMs. OWUI registers one such endpoint per project, scoped to the project's group, which
is how "each user only sees their project's tools" is enforced (research/16, research/21).

NOT exposed here: destroy / settings / delete-snapshot — those stay admin-only on the
REST/UI side, out of the chat tool surface.

NB: no `from __future__ import annotations` — it stringifies annotations and breaks
FastMCP tool introspection (issubclass on a str).
"""

import functools
import logging

from . import capabilities

log = logging.getLogger(__name__)


def _surface_errors(fn):
    """mcp 2.x reports any exception that is not a ToolError as only `Error executing tool <name>`
    (the cause stays in the server log), so a guest timeout or a deliberate ValueError hint ("call
    list_instances first") reached the model as a bare failure. Re-raise as ToolError with the
    cause; the SDK prefixes the tool name."""
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.shared.exceptions import MCPError

    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (ToolError, MCPError):
            raise
        except Exception as e:
            log.warning("mcp tool %s failed", fn.__name__, exc_info=True)
            raise ToolError(f"{type(e).__name__}: {e}" if str(e) else type(e).__name__) from e

    return wrapped


def mcp_asgi_app(srv):
    """The mounted ASGI app for ``srv``, with rvmc's transport settings.

    mcp 2.x moved the transport knobs off the constructor onto this call, so they live in ONE
    place here rather than at each mount site.

    ``streamable_http_path="/"`` makes the endpoint the mount root (``/mcp`` or ``/mcp/<pid>``),
    not ``/mcp/<pid>/mcp``. ``stateless_http`` because every caller (OWUI, the per-project
    code-servers, external agents) opens a fresh session per request.

    The Host check stays OFF, and that is deliberate. The SDK enables DNS-rebinding protection
    for a default localhost host — which a server MOUNTED into another ASGI app always looks
    like — and then froze a localhost-only Host allowlist, so every request arriving through
    Traefik (Host: app.<domain>) was rejected with `421 Misdirected Request`, silently, INSIDE
    the tool channel: OWUI got no tools and the model narrated tool calls as prose instead of
    running them. An allowlist would be whack-a-mole (legitimate callers arrive under several
    Hosts) and the check guards a threat this mount does not have: `_McpGate` demands a
    bearer/minted token or the Traefik-injected proxy secret, and with no CORS middleware a
    cross-origin POST needs a preflight that nothing here answers.
    """
    from mcp.server.transport_security import TransportSecuritySettings

    return srv.streamable_http_app(
        streamable_http_path="/",
        stateless_http=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )


def build_mcp(ctl, pid: str | None = None):
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.types import ToolAnnotations

    from . import auth

    # mcp 2.x: FastMCP is MCPServer, and the transport settings moved to streamable_http_app
    # (see mcp_asgi_app, which every mount goes through).
    class _Server(MCPServer):
        def tool(self, *args, **kwargs):
            register = super().tool(*args, **kwargs)
            return lambda fn: register(_surface_errors(fn))

    m = _Server(f"rvmc-{pid}" if pid else "rvmc", instructions=capabilities.UNTRUSTED_CONTENT_RULE)

    def _check(instance_id: str) -> str:
        """Validate the VM exists (and is in this project, for a per-project endpoint).
        Gives the agent a recovery hint instead of a bare not-found so it self-corrects."""
        try:
            inst = ctl.registry.get_instance(instance_id)
        except KeyError:
            raise ValueError(
                f"instance '{instance_id}' not found — call list_instances first to get valid instance ids"
            ) from None
        if pid is not None and inst.project_id != pid:
            raise ValueError(f"instance {instance_id} is not in project {pid}")
        return instance_id

    def _user(ctx: Context):
        """Build the calling User from the request (channel already gated by _McpGate)."""
        req = getattr(ctx.request_context, "request", None)
        headers = dict(req.headers) if req is not None else {}
        return auth.user_from_mcp(headers, ctl.config, pid=pid)

    def _token_candidates(ctx: Context) -> list[str]:
        """The tokens this request presents — resolved by the SAME rule the gate uses."""
        req = getattr(ctx.request_context, "request", None)
        return auth.token_candidates(dict(req.headers) if req is not None else {})

    def _deny_read_only(ctx: Context) -> None:
        """research/36 §5: a token minted with the `read-only` scope may not call a
        mutating tool. Only minted access tokens carry scopes; HMAC/forward-auth paths
        are unaffected (is_read_only returns False for them)."""
        if pid is None:
            return
        for tok in _token_candidates(ctx):
            if ctl.mcp_access_tokens.is_read_only(tok, pid):
                raise ValueError("this access token is read-only; mutating tools are not permitted")

    def _guard(ctx: Context, instance_id: str, admin: bool = False, *, mutates: bool = True):
        """RBAC for an instance-scoped tool: caller must see the project; admin=True
        additionally requires admin/owner (settings/hard-reset-grade ops). Mutating calls
        also enforce the read-only scope."""
        if mutates:
            _deny_read_only(ctx)
        _check(instance_id)
        user = _user(ctx)
        inst = ctl.registry.get_instance(instance_id)
        auth.require_project(user, ctl.registry.get_project(inst.project_id))
        if admin:
            auth.require_admin(user)
        return instance_id

    # --- catalog / lifecycle ---
    @m.tool()
    def list_catalog() -> list:
        """List available base images."""
        return capabilities.REGISTRY["list_catalog"].fn(ctl, pid, None)

    @m.tool()
    def list_revival_techniques() -> list:
        """List the revival technique library (id + when-to-use). Pick the technique(s) that fit the
        problem you're solving, then call revival_technique(technique_id) for the full recipe."""
        return capabilities.REGISTRY["list_revival_techniques"].fn(ctl, pid, None)

    @m.tool()
    def revival_technique(technique_id: str) -> dict:
        """Full recipe (problem, tools, ordered steps, caveats, guidance) for one revival technique
        id; returns the generic fallback technique for an unknown id."""
        return capabilities.REGISTRY["revival_technique"].fn(
            ctl, pid, None, technique_id=technique_id
        )

    @m.tool()
    def list_instances(ctx: Context, project: str = "") -> list:
        """List VM instances in this project."""
        target = pid or (project or None)
        user = _user(ctx)
        if target is not None:
            # A scoped listing (per-project endpoint, or global with an explicit
            # project) requires membership of that project — mirrors every other
            # project-scoped tool, which _guard/require_project first.
            auth.require_project(user, ctl.registry.get_project(target))
        else:
            # The global, all-projects listing is an admin view.
            auth.require_admin(user)
        return capabilities.REGISTRY["list_instances"].fn(ctl, target, user)

    @m.tool()
    def start_vm(base: str, ctx: Context, project: str = "") -> dict:
        """Clone a base image into the project and boot it."""
        _deny_read_only(ctx)
        auth.require_project(_user(ctx), ctl.registry.get_project(pid or project))
        return capabilities.REGISTRY["start_vm"].fn(ctl, pid or project, _user(ctx), base=base)

    @m.tool()
    def autopsy_report(ctx: Context, project: str = "") -> dict:
        """Read this project's artwork-autopsy analysis so you can ACT on it.

        Returns what the work IS (verdict / work_kind / entry point / runtime), the era-correct base
        VM the analysis suggests plus the matching catalog goldens (`catalog_matches` — pass one to
        `start_vm`), the network endpoints the artwork reaches (a dead host is something to serve
        from the archive, not ignore), and the revival runbook steps. Read this BEFORE `start_vm` to
        pick the right golden and know what to watch for. If the analysis is PAUSED awaiting the
        researcher's confirmation (a possible bundled runtime installer), that is reported instead of
        a full report — surface the `preflight` question rather than guessing."""
        target = pid or project or None
        if target is None:
            raise ValueError(
                "no project — call with project=<id> (or use a project-scoped endpoint)"
            )
        auth.require_project(_user(ctx), ctl.registry.get_project(target))
        return capabilities.REGISTRY["autopsy_report"].fn(ctl, target, _user(ctx))

    @m.tool()
    def revival_plan(ctx: Context, project: str = "") -> dict:
        """The autopsy report compiled into an ORDERED, executable revival plan — each step is a
        concrete {n, tool, args, why} you can run directly, instead of interpreting prose. In an arg,
        "$vm" means the instance id the start_vm step returns. Call this to get the exact sequence."""
        return capabilities.REGISTRY["revival_plan"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def power_vm(instance_id: str, action: str, ctx: Context, force: bool = False) -> dict:
        """Power action: start|stop|shutdown|restart|reset. stop/restart shut the guest OS down
        cleanly first (bounded wait, then hard power-off; result in "stop": {path, seconds});
        force=true powers off at once (unsaved guest writes are lost)."""
        # hard ops (force-restart / reset) are admin/owner, mirroring REST
        iid = _guard(ctx, instance_id, admin=action in ("reset", "restart"))
        return capabilities.REGISTRY["power_vm"].fn(
            ctl, pid, _user(ctx), instance_id=iid, action=action, force=force
        )

    # --- snapshots / capture ---
    @m.tool()
    def create_snapshot(instance_id: str, name: str, ctx: Context) -> dict:
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["create_snapshot"].fn(
            ctl, pid, _user(ctx), instance_id=iid, name=name
        )

    @m.tool()
    def revert_snapshot(instance_id: str, name: str, ctx: Context) -> dict:
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["revert_snapshot"].fn(
            ctl, pid, _user(ctx), instance_id=iid, name=name
        )

    @m.tool()
    def capture_start(instance_id: str, ctx: Context) -> dict:
        """Start capturing a VM's network traffic."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["capture_start"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def capture_recent(instance_id: str, ctx: Context, count: int = 100) -> list:
        """Read the latest captured packets."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["capture_recent"].fn(
            ctl, pid, _user(ctx), instance_id=iid, count=count
        )

    @m.tool()
    def capture_search(
        instance_id: str, display_filter: str, ctx: Context, count: int = 200
    ) -> list:
        """Catch specific traffic via a tshark display filter (http, dns, ip.addr==…)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["capture_search"].fn(
            ctl, pid, _user(ctx), instance_id=iid, display_filter=display_filter, count=count
        )

    # --- capture_summary (research/31) ---
    @m.tool()
    def capture_summary(instance_id: str, ctx: Context, max_items: int = 50) -> dict:
        """Digest of the VM's captured traffic answering 'what does this artwork
        try to reach?' — {http:[{host,method,path,status,type}], dns:[{name,answers}],
        tls_sni:[host…], other:[{peer,port,bytes}], conversations:[…], counts:{…}}.
        Cheap summary of the existing capture; use capture_search to drill into packets."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["capture_summary"].fn(
            ctl, pid, _user(ctx), instance_id=iid, max_items=max_items
        )

    # --- screen / input / media ---
    @m.tool()
    def send_key(instance_id: str, keys: str, ctx: Context) -> dict:
        """Send hypervisor keystrokes (space-separated KEY_* names), e.g.
        'KEY_ESC' or 'KEY_LEFTCTRL KEY_LEFTALT KEY_DELETE'."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["send_key"].fn(
            ctl, pid, _user(ctx), instance_id=iid, keys=keys
        )

    @m.tool()
    def screenshot(instance_id: str, ctx: Context):
        """A PNG screenshot of the VM screen (look at what the guest is showing)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["screenshot"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def list_resolutions(instance_id: str, ctx: Context) -> dict:
        """List the display modes the guest advertises (+ the current one), for set_resolution."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["list_resolutions"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def set_resolution(instance_id: str, width: int, height: int, ctx: Context) -> dict:
        """Set the guest's display resolution (persists); the VNC surface follows the guest mode."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["set_resolution"].fn(
            ctl, pid, _user(ctx), instance_id=iid, width=width, height=height
        )

    @m.tool()
    def list_isos() -> list:
        """List ISO images available to insert as a CD."""
        return ctl.list_isos()

    @m.tool()
    def insert_cd(instance_id: str, iso: str, ctx: Context) -> dict:
        """Insert an ISO from the library into the VM's CD-ROM (e.g. virtio-win drivers)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["insert_cd"].fn(ctl, pid, _user(ctx), instance_id=iid, iso=iso)

    @m.tool()
    def eject_cd(instance_id: str, ctx: Context) -> dict:
        """Eject the VM's CD-ROM."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["eject_cd"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool(annotations=ToolAnnotations(read_only_hint=True))
    def work_status(instance_id: str, ctx: Context) -> dict:
        """Latest cached work probe: liveness, Amiga tasks/ports or Mac current app/ticks."""
        iid = _guard(ctx, instance_id, mutates=False)
        return capabilities.REGISTRY["work_status"].fn(ctl, pid, _user(ctx), instance_id=iid)

    # --- in-guest agentbox: operate INSIDE the guest (needs the baked-in agent) ---
    @m.tool()
    def guest_status(instance_id: str, ctx: Context, probe: bool = False) -> dict:
        """Is the in-guest agent reachable? (heartbeat, channel, VM state); probe=true adds
        live hello metadata."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_status"].fn(
            ctl, pid, _user(ctx), instance_id=iid, probe=probe
        )

    @m.tool()
    def guest_run(instance_id: str, command: str, ctx: Context, timeout: int = 30) -> dict:
        """Run a command inside the guest (cmd /c …) → stdout/stderr/exit."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_run"].fn(
            ctl, pid, _user(ctx), instance_id=iid, command=command, timeout=timeout
        )

    @m.tool()
    def guest_python(instance_id: str, code: str, ctx: Context, timeout: int = 60) -> dict:
        """Run a Python script INSIDE the guest (the agentbox interpreter — Python 3.4 on XP).
        Batteries included (ctypes, pefile, lief, capstone, psutil, requests, pywin32/comtypes on
        Windows…) → drive Windows DLLs, inspect PE binaries, COM/ActiveX, processes, network."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_python"].fn(
            ctl, pid, _user(ctx), instance_id=iid, code=code, timeout=timeout
        )

    @m.tool()
    def guest_read_file(instance_id: str, path: str, ctx: Context, binary: bool = False) -> dict:
        """Read a file from inside the guest."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_read_file"].fn(
            ctl, pid, _user(ctx), instance_id=iid, path=path, binary=binary
        )

    @m.tool()
    def guest_write_file(
        instance_id: str, path: str, content: str, ctx: Context, base64: bool = False
    ) -> dict:
        """Write a file inside the guest (utf-8, or base64=true for binary)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_write_file"].fn(
            ctl, pid, _user(ctx), instance_id=iid, path=path, content=content, base64=base64
        )

    @m.tool()
    def guest_list_dir(instance_id: str, path: str, ctx: Context) -> list[dict]:
        """List a directory inside the guest."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_list_dir"].fn(
            ctl, pid, _user(ctx), instance_id=iid, path=path
        )

    @m.tool()
    def list_uploads(ctx: Context, project: str = "") -> list:
        """List files in the project's upload store (id, name, size, when) — the staged
        files you can push into a VM with push_upload_to_guest."""
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return capabilities.REGISTRY["list_uploads"].fn(ctl, proj.id, _user(ctx))

    @m.tool()
    def push_upload_to_guest(
        instance_id: str, upload_id: str, dest_path: str, ctx: Context
    ) -> dict:
        r"""Copy a file from the project's upload store INTO the guest at dest_path
        (absolute, e.g. C:\\temp\\installer.exe). upload_id comes from list_uploads."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["push_upload_to_guest"].fn(
            ctl, pid, _user(ctx), instance_id=iid, upload_id=upload_id, dest_path=dest_path
        )

    @m.tool()
    def guest_process_list(instance_id: str, ctx: Context) -> list[dict]:
        """List processes running in the guest."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_process_list"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def guest_list_windows(instance_id: str, ctx: Context) -> list[dict]:
        """List the guest's visible windows (id/title/app/x/y/w/h/visible)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_list_windows"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def guest_window_action(instance_id: str, action: str, id: str, ctx: Context) -> dict:
        """Drive a guest window: activate|close|minimize|maximize|move (select by id)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_window_action"].fn(
            ctl, pid, _user(ctx), instance_id=iid, action=action, id=id
        )

    @m.tool()
    def guest_send_keys(instance_id: str, keys: str, ctx: Context) -> dict:
        """Type into the guest (VA1 key tokens, e.g. {ctrl}a or {enter})."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_send_keys"].fn(
            ctl, pid, _user(ctx), instance_id=iid, keys=keys
        )

    @m.tool()
    def guest_click(
        instance_id: str, ctx: Context, x: int, y: int, button: int = 1, count: int = 1
    ) -> dict:
        """Click at guest screen coordinates."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_click"].fn(
            ctl, pid, _user(ctx), instance_id=iid, x=x, y=y, button=button, count=count
        )

    @m.tool()
    def guest_reg_read(instance_id: str, key: str, value: str, ctx: Context) -> dict:
        """Read a registry value in the guest."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_reg_read"].fn(
            ctl, pid, _user(ctx), instance_id=iid, key=key, value=value
        )

    @m.tool()
    def guest_reg_write(
        instance_id: str, key: str, value: str, data: str, ctx: Context, type: str = "REG_SZ"
    ) -> dict:
        """Write a registry value in the guest."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_reg_write"].fn(
            ctl, pid, _user(ctx), instance_id=iid, key=key, value=value, data=data, type=type
        )

    @m.tool()
    def guest_kill(instance_id: str, ctx: Context, name: str = "", pid_: int = -1) -> dict:
        """Force-kill a guest process by name or pid. On Windows pass the FULL image name
        (e.g. `firefox.exe`, not `firefox`) — taskkill matches the exact image name — or
        pass `pid_` from guest_process_list. Use this instead of telling the user to run
        taskkill themselves."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_kill"].fn(
            ctl, pid, _user(ctx), instance_id=iid, name=name, pid_=pid_
        )

    @m.tool()
    def guest_install_from_cd(
        instance_id: str, ctx: Context, installer: str = "", wizard_title: str = ""
    ) -> dict:
        """Run an installer from the mounted CD and walk its Next/Next/Finish dialogs (AutoIt)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_install_from_cd"].fn(
            ctl, pid, _user(ctx), instance_id=iid, installer=installer, wizard_title=wizard_title
        )

    @m.tool()
    def guest_screenshot(instance_id: str, ctx: Context):
        """Screenshot from INSIDE the guest (GDI; sees layered windows the host capture may miss)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_screenshot"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def wbc_install_guest_ca(instance_id: str, ctx: Context) -> dict:
        """Install the project's MITM root CA into this guest's trust stores (Windows
        root store + Firefox, Linux, Mac OS X keychain) so https sites load through the
        host intercept with NO cert warning. Automatic on VM start; call this to
        (re)install manually. Needs the project gateway + the CA generated."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["wbc_install_guest_ca"].fn(
            ctl, pid, _user(ctx), instance_id=iid
        )

    @m.tool()
    def wbc_enable(ctx: Context, project: str = "") -> dict:
        """Bring UP the project's wayback-cache-proxy stack (serves archived web so a
        legacy artwork's dead URLs resolve). The host intercepts every VM's :80/:443 into it."""
        _deny_read_only(ctx)
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return capabilities.REGISTRY["wbc_enable"].fn(ctl, proj.id, _user(ctx))

    @m.tool()
    def wbc_disable(ctx: Context, project: str = "") -> dict:
        """Tear DOWN the project's wayback-cache-proxy stack."""
        _deny_read_only(ctx)
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return capabilities.REGISTRY["wbc_disable"].fn(ctl, proj.id, _user(ctx))

    @m.tool()
    def wbc_status(ctx: Context, project: str = "") -> dict:
        """Is the project's wayback-cache-proxy running? + the guest-reachable proxy address."""
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return capabilities.REGISTRY["wbc_status"].fn(ctl, proj.id, _user(ctx))

    # --- stage 1: analysis (artwork-autopsy on the drive, research/68 §3.5) ---
    # The chat agent can kick off / follow the intake analysis of the project's
    # artwork bundle and read the deliverables (runbook, base-VM suggestion) to
    # advise which base image to start. All project-access-gated.
    def _analysis_project(ctx: Context, project: str) -> str:
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return proj.id

    @m.tool()
    def analysis_start(ctx: Context, project: str = "", filename: str = "") -> dict:
        """Dispatch the artwork-autopsy analysis of the project's artwork bundle (the
        file in the drive's artwork/ — largest file when `filename` is empty). Returns
        {job_id, filename, status}. Poll analysis_status; read analysis_report when done."""
        _deny_read_only(ctx)
        proj_id = _analysis_project(ctx, project)
        return capabilities.REGISTRY["analysis_start"].fn(
            ctl, proj_id, _user(ctx), filename=filename
        )

    @m.tool()
    def analysis_status(ctx: Context, project: str = "") -> dict:
        """Status of the project's autopsy analysis: queued/running/awaiting-confirmation/done/
        failed + report_ready + the suggested base VM (with matching catalog base ids) once done.
        `awaiting-confirmation` means STEP 1.5 paused for a possible bundled runtime — the
        `preflight` field carries the question; drive it with analysis_confirm / analysis_cancel."""
        return capabilities.REGISTRY["analysis_status"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def analysis_report(ctx: Context, project: str = "") -> dict:
        """The analysis deliverables off the drive: manifest (what the artwork IS),
        runbook (how to bring it up), suggestions (base VM + runtimes/tools), and the
        list of rendered KB doc names under analysis/kb/."""
        return capabilities.REGISTRY["analysis_report"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def analysis_confirm(ctx: Context, project: str = "") -> dict:
        """STEP 1.5 proceed: when analysis_status is `awaiting-confirmation` (autopsy found what
        looks like a bundled runtime installer), confirm the upload IS the artwork so the analysis
        resumes over the already-unpacked workspace. An installer CAN be the artwork (a
        self-installing / packed work) — only confirm when you (or the researcher) mean to proceed."""
        _deny_read_only(ctx)
        return capabilities.REGISTRY["analysis_confirm"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def analysis_cancel(ctx: Context, project: str = "") -> dict:
        """Cancel a running analysis (it composes a graceful partial) or DECLINE a preflight pause
        (the upload bundled the runtime — end the run so the artwork's own files can be re-uploaded)."""
        _deny_read_only(ctx)
        return capabilities.REGISTRY["analysis_cancel"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def agent_run(task: str, ctx: Context, project: str = "", max_steps: int = 40) -> dict:
        """Hand a WHOLE multi-step goal to rvmc's own agent, which drives the VM end-to-end and reports
        back — instead of you calling the low-level tools one by one.

        The agent runs rvmc's own controlled loop (its own model + a step budget) over the full
        toolset + the plugin system: it reads the autopsy report, boots the era-correct golden, starts
        network capture, runs the artwork's entry point, checks what it reached, and can author a
        conservation plugin. Use it for goals like "revive this artwork and tell me if it runs" or
        "build a plugin that serves the dead endpoint from the archive". Returns
        {reply, done, steps, tools_used, configured}. Prefer this over hand-driving the tools for any
        task that needs several steps."""
        _deny_read_only(ctx)
        proj = pid or project
        auth.require_project(_user(ctx), ctl.registry.get_project(proj))
        from .agent import run_agent

        return run_agent(ctl, proj, _user(ctx), task, max_steps=max_steps)

    @m.tool()
    def instance_capabilities(instance_id: str, ctx: Context) -> dict:
        """What ACTUALLY works on this VM's guest OS — capabilities, guest_os, agent runtime, log
        sources. Consult guest_status for the live VA1 tools list; optional tools differ by guest."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["instance_capabilities"].fn(
            ctl, pid, _user(ctx), instance_id=iid
        )

    @m.tool()
    def verify_running(instance_id: str, ctx: Context, expect_process: str = "") -> dict:
        """Revival signals for a VM: is the guest alive, is an expected process running, and what did
        the artwork reach on the network vs the autopsy's predicted endpoints (reached / missed /
        unexpected). EXTRACTS signals — YOU judge whether the work is 'revived'. Call after launching
        the entry point, before record_revival."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["verify_running"].fn(
            ctl, pid, _user(ctx), instance_id=iid, expect_process=expect_process
        )

    @m.tool()
    def compare_runs(run_a: str, run_b: str, ctx: Context, project: str = "") -> dict:
        """Compare two verify_running runs (their run_id) channel by channel: network, processes,
        liveness, screen_text (OCR; clock/date digits normalized). Returns differences per hard
        channel (these alone set the verdict), advisory_differences (screen_text: fuzzy OCR lines,
        noisy), not_compared (missing in a run; OCR empty; rendering uncertain) and verdict differences_found |
        no_differences_observed — never proof of equivalence. YOU judge what a difference means."""
        return capabilities.REGISTRY["compare_runs"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx), run_a=run_a, run_b=run_b
        )

    @m.tool()
    def record_revival(
        instance_id: str,
        revived: bool,
        ctx: Context,
        notes: str = "",
        snapshot: str = "",
        compared_with: str = "",
    ) -> dict:
        """Close the loop: record the revival OUTCOME to the artwork's drive (work/revival.json) and
        move it to the workbench stage, with an auto-captured screenshot as evidence. Call ONCE you've
        judged whether the work runs, so the result is durable and feeds the exhibition stage.
        compared_with: an earlier verify_running run_id; the compare_runs result is stored under
        `comparison`."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["record_revival"].fn(
            ctl,
            pid,
            _user(ctx),
            instance_id=iid,
            revived=revived,
            notes=notes,
            snapshot=snapshot,
            compared_with=compared_with,
        )

    # --- helpers: stock the drive from the tools library (research/68 §3) ---
    @m.tool()
    def helpers_suggestions(ctx: Context, project: str = "") -> dict:
        """The analysis' suggested runtimes for this artwork, each with matching
        tools-library candidates (id/name/version + AI tool-card) and which are
        already on the drive. Use before helpers_add to pick the right variant."""
        return capabilities.REGISTRY["helpers_suggestions"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def helpers_add(tool_id: str, ctx: Context, project: str = "") -> dict:
        """Copy one tools-library artifact (+ its provenance) onto the project's
        drive under helpers/. It reaches the guest on the next data-link CD build."""
        _deny_read_only(ctx)
        return capabilities.REGISTRY["helpers_add"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx), tool_id=tool_id
        )

    @m.tool()
    def helpers_list(ctx: Context, project: str = "") -> list:
        """The helpers currently on the project's drive (id, files, present)."""
        return capabilities.REGISTRY["helpers_list"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    # --- git save-points (PLAN §9) ------------------------------------------
    @m.tool()
    def savepoint_create(ctx: Context, project: str = "", label: str = "") -> dict:
        """ "I think that's it" — commit the project workspace (plugin/notes/analysis)
        as a git save-point, cross-referencing the VMs' current snapshot ids. Use
        after meaningful progress and before risky changes."""
        _deny_read_only(ctx)
        return capabilities.REGISTRY["savepoint_create"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx), label=label
        )

    @m.tool()
    def savepoints_list(ctx: Context, project: str = "") -> list:
        """The project's save-points, newest first (commit, at, label)."""
        return capabilities.REGISTRY["savepoints_list"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    # --- stage 3: promotion -> <drive>/exhibition/ (research/29 + 68) ------
    @m.tool()
    def promote(plugin_id: str, ctx: Context, project: str = "", instance_id: str = "") -> dict:
        """Export the finished plugin + the VM it was authored against as an
        exhibition bundle onto the drive (thin profile: overlay delta + base ref +
        checksums + provenance). The VM must be STOPPED first. Returns the bundle
        name/path + notes (e.g. a missing 'ready' snapshot)."""
        _deny_read_only(ctx)
        proj_id = _analysis_project(ctx, project)
        return capabilities.REGISTRY["promote"].fn(
            ctl, proj_id, _user(ctx), plugin_id=plugin_id, instance_id=instance_id
        )

    @m.tool()
    def list_bundles(ctx: Context, project: str = "") -> list:
        """Exhibition bundles already exported onto the project's drive, each with
        its checksum-verify summary."""
        return capabilities.REGISTRY["list_bundles"].fn(
            ctl, _analysis_project(ctx, project), _user(ctx)
        )

    # --- conservation plugins: author + bind (THE workbench deliverable) ---
    # The full loop, in the same chat where the agent drives the VM: discover the
    # contract -> scaffold/author files -> BIND into the controller -> test. Project-
    # scoped: files live in this project's plugin workspace (== code-server's dir) and
    # bind into this project's served registry. On the global endpoint a `project` arg
    # selects the project; on /mcp/<pid> it's fixed to pid. All project-access-gated.
    def _plugin_project(ctx: Context, project: str) -> str:
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return proj.id

    @m.tool()
    def plugin_spec() -> dict:
        """The self-describing plugin contract: the manifest schema + the registry
        `register_*` methods (with signatures + what each does) + the plugin dir layout
        and the setup(registry) entrypoint convention. CALL THIS FIRST when authoring a
        conservation plugin — write your manifest.yaml + plugin.py exactly to it. The same
        plugin then runs unchanged in the exhibition controller."""
        return capabilities.REGISTRY["plugin_spec"].fn(ctl, pid, None)

    @m.tool()
    def plugin_scaffold(name: str, ctx: Context, project: str = "") -> dict:
        """Scaffold a new plugin skeleton (manifest.yaml + plugin.py + web/index.html) in
        the project's plugin workspace. Returns the created dir + file list. Edit the files
        with write_plugin_file, then plugin_bind."""
        _deny_read_only(ctx)
        proj = _plugin_project(ctx, project)
        return capabilities.REGISTRY["plugin_scaffold"].fn(ctl, proj, _user(ctx), name=name)

    @m.tool()
    def list_plugin_files(ctx: Context, project: str = "") -> list:
        """List every file in the project's plugin workspace (relative path + size)."""
        return capabilities.REGISTRY["list_plugin_files"].fn(
            ctl, _plugin_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def read_plugin_file(path: str, ctx: Context, project: str = "") -> dict:
        """Read a file (e.g. 'my-plugin/plugin.py') from the project's plugin workspace."""
        return capabilities.REGISTRY["read_plugin_file"].fn(
            ctl, _plugin_project(ctx, project), _user(ctx), path=path
        )

    @m.tool()
    def write_plugin_file(path: str, content: str, ctx: Context, project: str = "") -> dict:
        """Create/overwrite a file in the project's plugin workspace (utf-8). This is how
        you AUTHOR a plugin: write '<plugin>/manifest.yaml', '<plugin>/plugin.py' (with
        def setup(registry): ...), '<plugin>/web/index.html'. Path escapes are rejected.
        After writing, call plugin_bind to load it into the controller."""
        _deny_read_only(ctx)
        return capabilities.REGISTRY["write_plugin_file"].fn(
            ctl, _plugin_project(ctx, project), _user(ctx), path=path, content=content
        )

    @m.tool()
    def plugin_bind(ctx: Context, project: str = "") -> dict:
        """BIND the project's authored plugin(s) into the controller: (re)load them from
        the workspace into the project's served registry and make their web/state/poll/
        signal handlers live. This is the step that turns authored code into a running
        plugin. Returns {ok, loaded:[ids], errors:[...]} — if a plugin failed to load the
        error/traceback is in `errors`, so fix your plugin.py and bind again.
        Project-admin only (the plugin runs inside the controller process)."""
        _deny_read_only(ctx)
        return capabilities.REGISTRY["plugin_bind"].fn(
            ctl, _plugin_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def list_plugins(ctx: Context, project: str = "") -> list:
        """List the plugins currently BOUND (loaded + served) for this project."""
        return capabilities.REGISTRY["list_plugins"].fn(
            ctl, _plugin_project(ctx, project), _user(ctx)
        )

    @m.tool()
    def plugin_state(ctx: Context, project: str = "") -> dict:
        """The aggregated state-provider output of the project's bound plugins — use this
        to TEST a plugin you just bound. Bound plugin web content is served at
        /plugins/<project>/<path>."""
        return capabilities.REGISTRY["plugin_state"].fn(
            ctl, _plugin_project(ctx, project), _user(ctx)
        )

    # === log viewer ===
    # Let the chat agent read the guest's Windows event logs while diagnosing an
    # artwork (e.g. why a legacy app crashed). Project-RBAC-gated via _guard.
    @m.tool()
    def guest_event_log(
        instance_id: str, ctx: Context, log: str = "System", count: int = 50
    ) -> dict:
        """Read the guest's Windows event log (log = System | Application | Security) —
        the most-recent `count` entries with level/time/source/event_id/message. Use
        this to diagnose why a legacy Windows artwork failed (a crash, a missing DLL, a
        service that won't start). Reads via the in-guest agent; works on XP..Win7+."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["guest_event_log"].fn(
            ctl, pid, _user(ctx), instance_id=iid, log=log, count=count
        )

    # --- host<->guest data-link (CD hack: universal RO host->guest) ---
    @m.tool()
    def datalink_list(ctx: Context, project: str = "") -> dict:
        """The project's data-link folder (files + ISO build status). Drop files here,
        attach to a VM, and the guest reads them off a CD-ROM — works on XP/9x/legacy
        with no guest drivers (universal read-only host->guest)."""
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return capabilities.REGISTRY["datalink_list"].fn(ctl, proj.id, _user(ctx))

    @m.tool()
    def datalink_build(ctx: Context, project: str = "", force: bool = False) -> dict:
        """(Re)build the project's data-link folder into a CD ISO (no-op if unchanged)."""
        _deny_read_only(ctx)
        proj = ctl.registry.get_project(pid or project)
        auth.require_project(_user(ctx), proj)
        return capabilities.REGISTRY["datalink_build"].fn(ctl, proj.id, _user(ctx), force=force)

    @m.tool()
    def datalink_attach(instance_id: str, ctx: Context, force: bool = False) -> dict:
        """Build + insert the project's data-link ISO into the VM's CD-ROM. The guest
        reads the shared folder off the CD drive (universal host->guest)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["datalink_attach"].fn(
            ctl, pid, _user(ctx), instance_id=iid, force=force
        )

    @m.tool()
    def datalink_detach(instance_id: str, ctx: Context) -> dict:
        """Eject the data-link CD from the VM."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["datalink_detach"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def datalink_pull(instance_id: str, guest_path: str, ctx: Context, name: str = "") -> dict:
        r"""guest->host: read a file from inside the guest (agentbox) into the project's
        data-link folder. guest_path is absolute (e.g. C:\\temp\\out.txt)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["datalink_pull"].fn(
            ctl, pid, _user(ctx), instance_id=iid, guest_path=guest_path, name=name
        )

    # === MEDIA CAPTURE + STREAMING (appended block) ===
    # Document a running artwork: save stills, record the screen, toggle audio.
    @m.tool()
    def save_screenshot(instance_id: str, ctx: Context) -> dict:
        """SAVE a PNG screenshot of the VM screen to the project's capture archive
        (conservation evidence — survives the session, unlike `screenshot` which
        just returns the image for you to look at). Returns the saved file info."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["save_screenshot"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def list_screenshots(instance_id: str, ctx: Context) -> list:
        """List the saved screenshots for this VM's project (newest first)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["list_screenshots"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def record_start(instance_id: str, ctx: Context, fps: int = 10, format: str = "webm") -> dict:
        """START recording the VM screen to a video file (webm/mp4) by sampling the
        display at `fps`. Use this to document an artwork running over time. Stop it
        with record_stop; the file is then downloadable from the project."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["record_start"].fn(
            ctl, pid, _user(ctx), instance_id=iid, fps=fps, format=format
        )

    @m.tool()
    def record_stop(instance_id: str, ctx: Context) -> dict:
        """STOP the in-progress screen recording and finalise the video file."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["record_stop"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def record_status(instance_id: str, ctx: Context) -> dict:
        """Is a screen recording in progress for this VM? + elapsed/fps/file."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["record_status"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def list_recordings(instance_id: str, ctx: Context) -> list:
        """List the finished screen recordings for this VM's project (newest first)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["list_recordings"].fn(ctl, pid, _user(ctx), instance_id=iid)

    @m.tool()
    def audio_status(instance_id: str, ctx: Context) -> dict:
        """Is the VM's audio host-capturable (defined with a capture audiodev)? +
        whether a live stream is running. The browser plays the stream over the
        websocket at /ws/instances/<iid>/audio (the 'Enable sound' toggle)."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["audio_status"].fn(ctl, pid, _user(ctx), instance_id=iid)

    # === end media capture + streaming block ===

    # --- advanced VM hardware (operator/global endpoint only) ---
    if pid is None:

        @m.tool()
        def get_domain_xml(instance_id: str, ctx: Context) -> dict:
            """Get a VM's libvirt domain XML (advanced hardware config). Admin only."""
            _guard(ctx, instance_id, admin=True)
            return {"xml": ctl.get_xml(instance_id)}

        @m.tool()
        def set_domain_xml(instance_id: str, xml: str, ctx: Context) -> dict:
            """Replace a VM's domain XML (validated + backed up; applies on next boot).
            Admin only. e.g. flip <video> to std/vga + vgamem to fix the mouse offset."""
            _guard(ctx, instance_id, admin=True)
            ctl.set_xml(instance_id, xml, by=_user(ctx).username)
            return {"ok": True, "note": "applies on next boot/restart"}

        @m.tool()
        def revert_domain_xml(instance_id: str, ctx: Context) -> dict:
            """Revert the last domain-XML change (last-known-good). Admin only."""
            _guard(ctx, instance_id, admin=True)
            ctl.revert_xml(instance_id, by=_user(ctx).username)
            return {"ok": True}

        @m.tool()
        def set_audio_capture(
            instance_id: str, ctx: Context, enable: bool = True, sound_model: str | None = None
        ) -> dict:
            """Define a VM with a host-capturable audiodev (into its PipeWire null sink) so
            its audio can be streamed to the browser (the 'Enable sound' toggle). Admin only;
            applies on next boot. sound_model is x86 only (default ac97); ppc/mac99 and q800
            use their onboard sound. enable=False reverts audio to 'none'. Requires a
            PipeWire daemon on the host (see docs)."""
            _guard(ctx, instance_id, admin=True)
            return ctl.set_audio_capture(
                instance_id, enable=enable, sound_model=sound_model, by=_user(ctx).username
            )

        @m.tool()
        def hosts_entries() -> dict:
            """The /etc/hosts block the stack needs for name resolution
            (auth./chat./llm./app.<domain> -> host IP, plus per-project names).
            DNS is the deployer's job; grab this `block` to paste it when there's
            no DNS. Returns {block, path, ip, domain}."""
            return ctl.hosts_preview()

        # --- ADMIN project-lifecycle tools (GLOBAL endpoint only) ---
        # These mirror the REST admin provisioning surface. They live ONLY on the global
        # /mcp (this `pid is None` block) and EACH re-checks auth.require_admin(_user) so a
        # forwarded non-admin identity is rejected. The _McpGate also never accepts a minted
        # per-project access token on the global mount (self.pid is None there), so a
        # project-scoped token cannot reach these at all.
        def _admin(ctx: Context):
            user = _user(ctx)
            auth.require_admin(user)
            return user

        @m.tool()
        def list_projects(ctx: Context) -> list:
            """List ALL projects with their groups + instance counts (admin/owner only)."""
            _admin(ctx)
            return [
                {"id": p.id, "groups": p.groups, "instances": len(p.instances)}
                for p in ctl.list_projects()
            ]

        @m.tool()
        def provision_project(
            id: str, ctx: Context, groups: list | None = None, wbc: bool | None = None
        ) -> dict:
            """Idempotently provision a project to a fully-correct state (registry +
            Authentik forward-auth + OWUI tool-server + wbc) and return a structured
            report. Admin/owner only. Safe to repeat. `groups` = registry Authentik
            groups; `wbc` True/False forces the wbc proxy, null follows the stack default."""
            user = _admin(ctx)
            rep = ctl.provisioner.ensure(id, groups=list(groups or []), wbc=wbc, by=user.username)
            return rep.as_dict()

        @m.tool()
        def reconcile_project(id: str, ctx: Context) -> dict:
            """Heal an EXISTING project by re-running every provisioning step idempotently
            (fixes a half-provisioned project). Admin/owner only."""
            user = _admin(ctx)
            proj = ctl.registry.projects.get(id)
            if proj is None:
                raise ValueError(f"project '{id}' not found")
            return ctl.provisioner.ensure(id, groups=list(proj.groups), by=user.username).as_dict()

        @m.tool()
        def provision_status(id: str, ctx: Context) -> dict:
            """Which provisioning steps are done/missing for a project — registry groups,
            Authentik groups/proxy-app/flows, OWUI connection, wbc, members. Admin/owner
            only. Surfaces a half-provisioned project (e.g. Authentik flows-not-found)."""
            _admin(ctx)
            if id not in ctl.registry.projects:
                raise ValueError(f"project '{id}' not found")
            return ctl.provisioner.status(id)

        @m.tool()
        def add_member(
            id: str,
            ctx: Context,
            username: str = "",
            email: str = "",
            name: str = "",
            as_admin: bool = False,
        ) -> dict:
            """Onboard a user into a project: add them to proj-<id> (+ rvmc-users), or
            proj-<id>-admin if as_admin, creating the Authentik user if new, then sync
            their OWUI role. Admin/owner only."""
            user = _admin(ctx)
            if id not in ctl.registry.projects:
                raise ValueError(f"project '{id}' not found")
            if not (username or email):
                raise ValueError("username or email is required")
            uname = username or email.split("@", 1)[0]
            res = ctl.project_add_member(
                id, username=uname, email=email, name=name, as_admin=as_admin
            )
            ctl._audit(
                user.username,
                "project_add_member",
                id,
                target_user=uname,
                email=email,
                as_admin=as_admin,
                ok=res.get("ok"),
                via="mcp",
            )
            if res.get("ok"):
                try:
                    from . import owui_promote

                    owui_promote.sync_roles(ctl.config)
                except Exception:
                    pass
            return res

        @m.tool()
        def destroy_project(id: str, ctx: Context, purge: bool = False) -> dict:
            """Delete a project and ALL its VM instances (overlays + domains removed),
            plus its Authentik groups/app, OWUI tool-server, and code-server container.
            Admin/owner only. Destructive + irreversible. ``purge=True`` ALSO deletes
            the project's on-disk data (datalink folder, plugin workspace, captures,
            wbc WARCs) — leave it False to preserve the researcher's deliverable."""
            user = _admin(ctx)
            if id not in ctl.registry.projects:
                raise ValueError(f"project '{id}' not found")
            # Full teardown incl. best-effort Authentik + OWUI cleanup.
            res = ctl.delete_project(id, purge=purge, by=user.username)
            ctl._audit(user.username, "destroy_project", id, via="mcp", purge=purge)
            return res

    # --- bug reports ("Report a problem", research/35 v1) ----------------
    # report_bug is callable by any project member (mirrors the REST submit) so the
    # AI agent can file a report on the user's behalf when it sees an error it can't
    # recover from; list_bug_reports is admin-only (the read surface is marc's).
    @m.tool()
    def report_bug(instance_id: str, ctx: Context, note: str = "", title: str = "") -> dict:
        """File a "Report a problem" for a VM the caller can access: snapshots the
        instance state + the rvmc/container/agentbox logs + a VM screenshot so an
        admin can see what went wrong. Use when something fails and you can't fix it
        (e.g. a chat tool error, a VM that won't load). Returns {id}. `note` =
        what happened; `title` = a short summary."""
        iid = _guard(ctx, instance_id)
        return capabilities.REGISTRY["report_bug"].fn(
            ctl, pid, _user(ctx), instance_id=iid, note=note, title=title
        )

    @m.tool()
    def list_bug_reports(ctx: Context) -> list:
        """List filed bug reports, newest first (admin/owner only). Each row has
        id/created_at/by/project/instance/route/title — read the controller's
        state/bugs/<id>/report.json for the full bundle."""
        auth.require_admin(_user(ctx))
        return ctl.list_bug_reports()

    return m
