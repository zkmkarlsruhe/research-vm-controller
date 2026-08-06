# Research VM Controller

A browser-based, AI-assisted **research workbench for born-digital artworks**. A researcher
creates a *project*, clones a *base VM* (e.g. Windows XP), works inside it through an in-browser
screen, attaches a network monitor, writes analysis plugins in a web IDE, and keeps
snapshots + git save-points — all to **understand and conserve** the inner workings of legacy
software art.

Generic, config-driven core extracted from ZKM's `exhibition-vm-controller` (MIT). The
exhibition-specific autonomy (kiosk, heartbeat auto-revert, Arduino) is deliberately **removed** —
a research VM must never silently reset state under a researcher.

- **Project:** born-digital-Kunst Forschungsplattform (COSE / unibz–Leiden), PI Inge Hinterwaldner
- **Status:** alpha — deployed + in active use; APIs still moving
- **Use:** academic; born-digital-art conservation

## Run it locally (single-user, no auth)

The controller is a single process — **no database, no message broker**. The one hard
dependency is **libvirt / qemu-KVM**; everything else is optional (see the table below).

```bash
# get the workbench with its shared lib (vmctl-core) as a sibling submodule
git clone --recurse-submodules https://github.com/zkmkarlsruhe/vmctl
cd vmctl/research-vm-controller

# deps: libvirt + qemu/KVM on the host, plus Poetry and Node 20+
poetry install                      # installs vmctl-core (../vmctl-core path dep) + the controller
( cd web && npm ci && npm run build )   # builds the SPA into rvmc/static/ (served by the API)

# run in single-user mode: every request is the local owner, no Authentik, no login
RVMC_AUTH_MODE=local poetry run rvmc serve     # http://127.0.0.1:8000
```

Open the URL, create a project, clone a base VM, drive it in the browser. Handy knobs:
`RVMC_DOCKER_CMD=docker` if your user is in the `docker` group (the default assumes
passwordless-sudo docker); `RVMC_WEBSTORE_ENABLE=false` to skip the in-guest webstore's
iptables/sudo step.

**Optional features — add a dependency, unlock a capability:**

| add | unlocks |
|---|---|
| a Docker daemon | in-browser **code-server** IDE + the **wayback-cache-proxy** (legacy-web archiving) |
| any OpenAI-compatible endpoint (`RVMC_OWUI_URL` / `RVMC_LLM_URL`) | **AI** chat + code autocomplete |
| Postgres + the autopsy service (`RVMC_AUTOPSY_URL`) | **artwork-autopsy** analysis handoff |

For the multi-tenant **server** deployment (Traefik + Authentik forward-auth RBAC), leave
`RVMC_AUTH_MODE` at its default (`forward`) and see [`deploy/`](deploy/).

## Docs

- [`PLAN.md`](PLAN.md) — design & build plan (domain model, flows, milestones)
- [`research/`](research/) — deep-dive notes: snapshots, noVNC, guest I/O, network monitor, web-IDE/AI/MCP
- [`docs/diagrams/`](docs/diagrams/) — architecture diagrams (three audience altitudes) + generators
- **KB context** (why / funding / infra-source / people): Outline card `b212f7a8-217c-4b82-aeba-ef9aa19c0b85`

The KB holds the *cross-cutting context* (people, funding, GARR-vs-GWDG, decisions); this repo
holds *how it's built*. They cross-link — keep it that way, don't duplicate.

## License

MIT — see [`LICENSE`](LICENSE). © 2026 Marc Schütze @ ZKM | Center for Art and Media Karlsruhe.
A **ZKM Open-Source project**, part of the vmctl family, led by Marc Schütze as head researcher.
