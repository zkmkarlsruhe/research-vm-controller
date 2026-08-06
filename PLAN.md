# Research VM Controller — Design & Build Plan

**Status:** planning · **Date:** 2026-06-20
**Project:** born-digital-Kunst Forschungsplattform (COSE / unibz–Leiden), PI Inge Hinterwaldner
**Base:** generic core extracted from `exhibition-vm-controller` (ZKM, MIT)
**KB:** `b212f7a8-217c-4b82-aeba-ef9aa19c0b85`

> **⚠️ Superseded structure (decisions 2026-06-20).** This doc's "extract core in place" framing is
> outdated. Current structure: base folder `/x/coding/01-zkm/vmctl/` holding **two repos + a shared
> Poetry `vmctl-core` package** — `vmctl-core/` (shared: backends, the **new shared plugin spec**,
> snapshots, screen, guest I/O) + `research-vm-controller/` (this app) + later
> `exhibition-vm-controller/`. **Exhibition must run without research** (dep arrow: app → core only).
> The **plugin is the deliverable** (built in research, promoted to exhibition); both controllers
> conform to the shared plugin spec. **All Python = Poetry, never pip.**
> Additions: **per-project wayback-cache-proxy**; **live testing happens on a new Proxmox node**
> (not the laptop). Authoritative first-phases plan:
> `~/.claude/plans/lets-write-a-correct-parallel-hejlsberg.md`.

> **⚠️ Refocus (2026-07-02): the artwork drive.** §2's project-as-realm model is being
> re-centered on **project = one artwork** with a per-artwork **drive** — one directory
> holding the artwork files + helpers + every stage's output, flowing
> **analysis (artwork-autopsy) → workbench (this app) → exhibition (bundle per
> `research/29`)**. Design: `research/68-artwork-drive.md`.

---

## 1. Goal

A browser-based, AI-assisted research workbench for born-digital artworks. A researcher
creates a **project**, picks a **base VM** ("let's try XP"), the system **clones** it into the
project, boots it, lets them **upload files / auto-link a data folder**, work inside via an
**in-browser screen**, with a **network monitor** attached and a **web code editor** pre-seeded
with a **plugin skeleton**. Multiple VMs per project, snapshot/revert, **auto-snapshot every X
min**, **git save-points**, and a growing **shareable tool collection**.

Generic by design: one image, config-driven, deployable to different substrates ("any stack").
**Academic use; tools shared only between institutes (legal).**

**Not** the exhibition controller's job: no autonomous kiosk, no heartbeat auto-revert, no
Arduino. A research VM must never silently reset state under a researcher.

---

## 2. Domain model

```
BaseImage (catalog, read-only golden templates)
  id, os, name, qcow2/volume ref, guest_agent: yes/no, notes/hints

Project (a "realm")
  id, owner/group
  workspace  (git repo: tools/  plugins/  notes/  data/)
  data_shares (host dirs exposed to VMs)
  instances  : { instance_id -> VMInstance }
  tools      : MCP tool collection (the project's slice of the shared library)

VMInstance (a running clone inside a project)
  id, base_id, backend (qemu-direct | libvirt-broker)
  disk = linked clone (qcow2 overlay, backing = BaseImage)  ← instant, cheap
  vnc_endpoint, net (isolated subnet + monitor), data_link
  snapshots: manual + auto-timer
```

Key shift vs exhibition controller: the controller is **project-scoped and multi-VM**.
`VMManager` (1 VM) → `VMInstance` (1 clone) + a `Project` that owns many of them and a
`BaseImageCatalog` to clone from.

---

## 3. The flows (UX-first — this is what "easy to use" means)

**Create project** → empty realm + git workspace + code-server seeded with a plugin skeleton.

**Start a VM** → pick base ("XP") → `clone(base) → overlay qcow2 → boot` → appears in project
with a noVNC screen. Seconds, not minutes (linked clone).

**Get data in/out:**
- *Upload files* → QEMU-GA `guest_write_file` (works on any guest incl. XP).
- *Auto-link a folder* → a per-project **data share** mounted in the guest:
  legacy Windows → SMB/Samba mapped drive; Linux → virtiofs/9p. Drop files in the host folder,
  they appear in the VM (and vice-versa).
- *Browser inside the VM* → `guest_exec` launches the guest's own browser at a URL to pull
  data; combined with the network monitor to capture what it fetches.

**Work** → noVNC to drive the VM; code-server (web) to build a plugin/tool against the skeleton;
network monitor panel shows captured traffic.

**Checkpoints:**
- *VM snapshots* — manual ("snapshot before I try X"), **auto every X min**, list/revert/delete.
- *Git save-point* — "I think that's it" button → commits the workspace; optionally tags the
  current VM snapshot id so a save-point can restore code + VM together. (See §7 decision.)

**Multiple VMs** — same flow N times in one project (e.g. XP + Win98 side by side).

---

## 4. Routing — single base domain, path-based (no per-service subdomains)

Domains are painful to provision per project, so **everything lives under one base domain on
paths**. Traefik (one router, prefix-strip middleware per backend) fans out:

```
research-vm.xx.yy/
  /admin/                         control plane: project list, base catalog, spawn/destroy
  /project_<id>/                  project landing (status, VM list)
    /project_<id>/vmviewer/<inst>/   noVNC screen for instance <inst> (websocket)
    /project_<id>/code/              code-server (workspace + plugin skeleton)
    /project_<id>/notes/             notes
    /project_<id>/monitor/           network monitor panel
    /project_<id>/api/               project-controller REST + MCP (Streamable-HTTP)

chat.research-vm.xx.yy             ONE shared OWUI (single instance, see §5) —
                                   the only subdomain; OWUI can't run under a path.
                                   Covered by a wildcard *.research-vm.xx.yy cert.
```

Auth: Authentik forward-auth on the whole base domain; per-path/project authorization scopes a
user to their project(s); `/admin` gated to staff.

**Sub-path gotchas to handle (each backend must run under a prefix + pass websockets):**
code-server (proxy base path), OWUI (base-url/relative assets), noVNC (static — trivial),
controller (root_path). The spawner renders the prefix into each service's config.

---

## 5. AI surface — ONE shared OWUI, project context per workspace

A single shared OWUI for the whole platform at `chat.research-vm.xx.yy` (NOT one per project —
solo-admin governance: managed/minimal over sprawl; and OWUI can't live under a path anyway).
Project isolation happens *inside* the one instance:
- Each project = an OWUI **workspace/model** wired to that project's **MCP tool-server**
  (`/project_<id>/api/mcp`, **Streamable-HTTP** — OWUI rejects SSE MCP) + that project's files,
  scoped to a `lab/*` LiteLLM key.
- **Authentik groups → OWUI groups** gate which user sees which project's workspace/tools — Group
  A never sees Group B's VM tools or files. Tool-server registration is **admin-only** in OWUI →
  the spawner (admin token) registers/unregisters each project's MCP connection + workspace on
  create/destroy, and **busts the Redis `TOOL_SERVER_CONNECTIONS` cache** (documented OWUI gotcha).
- The project MCP endpoint exposes: VM tools (screenshot, send-key, guest-exec, snapshots) +
  filesystem tools scoped to `/work` + the project's installed tools. The AI can see the screen,
  poke the guest, snapshot before trying things, read/write the workspace.
- **Inference** via LiteLLM alias-first (`lab/chat-default`, `lab/coder` → IT4LIA); swap model in
  one place (marc's `zkm/*` convention — KB `dff65e0c`).

Net effect: one chat instance, per-project context via workspace+MCP; the SAME tool collection
feeds chat (OWUI) and editor (Continue.dev Agent mode in `/code`). One tool library, two
front-ends.

---

## 6. Architecture

```
 CONTROL PLANE (shared, one per deployment)
   /admin/ : project registry · BaseImage catalog · spawner (Docker/Portainer API)
   chat.research-vm.xx.yy : ONE shared OWUI (per-project workspace + MCP tool-server,
                            Authentik-group scoped; spawner registers/unregisters per project)
        │ creates one stack per project, registers its Traefik path routes
        │ + a workspace/MCP connection in the shared OWUI
        ▼
 PROJECT STACK (per project)                       served under /project_<id>/
   project-controller (FastAPI, multi-VM)   ──MCP(Streamable-HTTP)──►  shared OWUI · Code-Server(/code, Continue.dev)
     ├─ Project / VMInstance / catalog-clone
     ├─ noVNC proxy (websockify)            per VM screen → /vmviewer/<inst>/
     ├─ snapshot mgr (manual + auto-timer)
     ├─ git save-points (→ Forgejo/GitLab)
     ├─ data shares (samba / virtiofs)
     ├─ network monitor (pcap + mitmproxy + optional FakeNet-NG)  → /monitor/
     └─ tool provider registry (MCP)
   code-server  (workspace + plugin skeleton)
   wayback-cache-proxy  (PER PROJECT — own instance; archived-web resilience so the
                         artwork's dead/Wayback dependencies keep resolving offline.
                         Reuses /x/coding/01-zkm/wayback-cache-proxy; pairs with the
                         network monitor's mitmproxy record/replay)
   [werk-vms]   qemu-direct: in-stack | libvirt-broker: on a VM node
   s3 area      (GARR-Cubbit)
        │
   VMBackend abstraction (unchanged from prior plan)
   ├─ qemu-direct     QEMU/QMP + guest-agent vsock, qcow2 overlays, /dev/kvm
   └─ libvirt-broker  whitelisted virsh-broker socket → bare-metal node
```

### vmctl-core (shared lib — extract from exhibition repo, no behaviour change)
`backends/` (VMBackend + 2 impls) · `catalog.py` (base images + linked clone) ·
`instance.py` / `project.py` · `snapshots.py` (incl. auto-timer) · `mcp_host.py`
(host tools + guest-agent bridge) · `guest_agent.py` (upload/exec) · `datalink.py`
(samba/virtiofs) · `capture/` (pcap, mitmproxy, fakenet) · `tools/` (provider registry +
scaffold) · `plugins.py` · `config.py`.

`exhibition-vm-controller` and `research-vm-controller` both depend on it. The exhibition
release (DOI'd, in production) keeps working through the refactor.

---

## 7. Tool provider system (the shareable collection)

- A **tool** = a versioned module exposing one or more MCP tools (host- or guest-side action,
  or analysis helper). Lives in `workspace/tools/<name>/` and/or an installed library.
- One **MCP endpoint** aggregates: built-in host/guest tools (from `mcp_host.py`) + the
  project's installed tools. OWUI and Continue.dev both point here.
- **Scaffold:** `vmctl tool new <name>` drops a skeleton (manifest + handler + schema) into the
  code-server workspace — this *is* the "plugin skeleton" the editor opens with.
- **Share bundle:** a tool packages to a self-describing bundle (manifest + code + version +
  licence) → exchange between institutes. Registry tracks origin/licence so sharing stays legal
  and attributable. Inter-institute only, by policy.

---

## 8. Config (sketch — per project, rendered by the spawner)

```yaml
project_id: sample-work-grp3
backend: qemu-direct            # | libvirt-broker
catalog:                        # which base images this deployment offers
  - {id: winxp,  os: windows-xp, agent: true}
  - {id: macos9, os: mac-os-9,   agent: false}
instances_default:
  auto_snapshot_minutes: 10
  network: isolated             # per-VM subnet + monitor
  monitor: {pcap: true, mitmproxy: true, fakenet: false}
  data_link: auto               # samba for legacy-win, virtiofs for linux
git:
  remote: https://forgejo.../grp3/sample-work.git
  workdir: /work
routing:                        # single base domain, path-based
  base_domain: research-vm.xx.yy
  path_prefix: /project_sample-work-grp3
ai:
  owui: shared                  # ONE platform-wide OWUI (chat.research-vm.xx.yy);
                                # spawner registers this project as a workspace + MCP tool-server
  mcp_endpoint: /project_sample-work-grp3/api/mcp   # Streamable-HTTP
  llm_alias: lab/chat-default   # LiteLLM alias-first → IT4LIA (never a raw model name)
auth: {trust_proxy: true}       # Authentik forward-auth in front
storage: {s3_endpoint: ...}     # GARR-Cubbit
broker: {socket: /run/cons/virsh.sock}   # libvirt-broker only
```

Everything optional defaults off; minimal project = backend + catalog + git.

---

## 9. Decisions & open points
- **Save-point semantics (DECIDED 2026-06-20):** git versions **only the workspace**
  (tools/notes/data refs); a save-point *also records the current VM snapshot id* of each
  running instance into the commit (e.g. `.savepoint.json`). Reverting a save-point restores
  code; **VM revert stays a separate, explicit action** — no surprise live-VM resets. Clean
  separation, snapshots and git are independent axes that a save-point cross-references.
- **VM backend (DECIDED 2026-06-20):** pluggable `VMBackend`; ship both `qemu-direct` and
  `libvirt-broker` behind one config switch.
- Data-link default for legacy Windows: Samba mapped drive (recommended) vs GA-only upload.
- GARR `/dev/kvm` in containers → sets the *default* backend on GARR (abstraction means we
  don't have to pick now).
- Forgejo vs unibz GitLab for the git remote (keep remote generic either way).

---

## 10. Build phases
1. **vmctl-core extraction + VMBackend** (libvirt-broker first); exhibition still runs.
2. **Catalog + linked-clone + multi-VM Project controller** — pick base, clone, boot N.
3. **In-browser screen + data in/out** — noVNC, GA upload, data-folder link, browser-in-VM.
4. **Network monitor** per VM — pcap + mitmproxy panel + optional FakeNet-NG.
5. **Checkpoints** — snapshots (manual + auto-timer) + git save-points.
6. **Tool provider system** — MCP registry + `tool new` scaffold + share bundle; code-server skeleton.
7. **AI surface** — per-project OWUI wired to controller MCP + workspace files; LiteLLM/IT4LIA.
8. **Path routing + qemu-direct backend + Compose template + spawner contract.**

First demo-able artifact = end of phase 3 (create project → clone XP → upload + browse + screen).
Path routing (phase 8) is the integration glue — prove single-stack locally first, then wire
the Traefik prefix scheme + spawner.
