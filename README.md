# Research VM Controller

> **Made with and by AI.** The code, tests and documentation were written by AI agents. Verified by automated tests, a CI merge gate and a conservator in the loop. [How this was made](https://vmctl.org/how-this-was-made/)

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

# base catalog: copy the example and point its paths at your golden images
cp bases/catalog.example.yaml bases/catalog.yaml

# run in single-user mode: every request is the local owner, no Authentik, no login
RVMC_AUTH_MODE=local poetry run rvmc serve     # http://127.0.0.1:8000
```

Open the URL, create a project, clone a base VM, drive it in the browser. Handy knobs:
`RVMC_DOCKER_CMD` if your user is not in the `docker` group (default plain `docker`; root-only
host calls such as iptables go through `RVMC_SUDO_CMD`, default `sudo -n`); `RVMC_WEBSTORE_ENABLE=false` to skip the in-guest webstore's
iptables/sudo step.

**Settings without a default.** These are per-deployment; the feature stays off until you set them:

| env var | without it |
|---|---|
| `RVMC_CATALOG_PATH` | `bases/catalog.yaml` (copy of `bases/catalog.example.yaml`) |
| `RVMC_TRAEFIK_DYNAMIC_DIR` | no code-server or wayback proxy (no Traefik routes are written) |
| `RVMC_WBC_IMAGE` | wayback cache proxy disabled (build it from [wayback-cache-proxy](https://github.com/zkmkarlsruhe/wayback-cache-proxy)) |
| `RVMC_AGENT_MODEL` (+ `RVMC_LLM_URL`) | the agent reports "AI not configured" |
| `RVMC_CODE_AI_CHAT_MODEL`, `RVMC_CODE_AI_AUTOCOMPLETE_MODEL` | that role is left out of the code-server assistant config |
| `RVMC_MCP_TOKEN` | the MCP endpoints are not mounted (REST stays up) |

**Optional features — add a dependency, unlock a capability:**

| add | unlocks |
|---|---|
| a Docker daemon | in-browser **code-server** IDE + the **wayback-cache-proxy** (legacy-web archiving) |
| any OpenAI-compatible endpoint (`RVMC_OWUI_URL` / `RVMC_LLM_URL`) | **AI** chat + code autocomplete |
| Postgres + the autopsy service (`RVMC_AUTOPSY_URL`) | **artwork-autopsy** analysis handoff |

For the multi-tenant **server** deployment (Traefik + Authentik forward-auth RBAC), leave
`RVMC_AUTH_MODE` at its default (`forward`) and see the
[multi-tenant guide](https://docs.vmctl.org/operations/multi-tenant/).

## Docs

- [`PLAN.md`](PLAN.md) — design & build plan (domain model, flows, milestones)
- [docs.vmctl.org](https://docs.vmctl.org/) — user and operator documentation
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — checkout layout, dev setup, the checks CI runs
- [`docs/iteration-report.md`](docs/iteration-report.md) — document an instance treatment against its retained reference and acceptance capture

**Feedback:** [GitHub issues](https://github.com/zkmkarlsruhe/research-vm-controller/issues) or [hello@vmctl.org](mailto:hello@vmctl.org).

## Part of the vmctl family

An artwork flows **analysis → workbench → exhibition**:

1. **Analysis** — [`artwork-autopsy`](https://github.com/zkmkarlsruhe/artwork-autopsy) works out what the artwork is and what it needs to run.
2. **Workbench** — [`research-vm-controller`](https://github.com/zkmkarlsruhe/research-vm-controller) (this repo) revives it in a period VM.
3. **Exhibition** — [`exhibition-vm-controller`](https://github.com/zkmkarlsruhe/exhibition-vm-controller) runs a self-healing exhibition copy.

Superproject with the family repositories as submodules: [`zkmkarlsruhe/vmctl`](https://github.com/zkmkarlsruhe/vmctl) · project site: [vmctl.org](https://vmctl.org)

## License

MIT — see [`LICENSE`](LICENSE). © 2026 Marc Schütze @ ZKM | Center for Art and Media Karlsruhe.
A **ZKM Open-Source project**, part of the vmctl family, led by Marc Schütze as head researcher.

## Made with and by AI

**The code, the tests and the documentation in this repository were written by AI agents, directed
by one conservator at ZKM.** Not assisted, not autocompleted. The full statement is at
[vmctl.org/how-this-was-made](https://vmctl.org/how-this-was-made/).

**How it is verified.**

- **Automated tests.** Every change runs the test suite in CI, on synthetic bytes rather than lucky
  fixtures.
- **A CI merge gate.** A change reaches `main` only when its full pipeline is green.
- **A conservator in the loop.** A conservator sets every task, checks the results against real
  artworks and decides what ships.
- **Evidence, not assertions.** Facts are extracted deterministically and carry their evidence.
  Coverage is reported honestly, including where a walk only got halfway. Formats we
  reverse-engineer are written down, so a finding can be re-derived by someone who does not trust
  us.

**Why.** Media-art conservation has an enormous surface and a tiny workforce: every work is a
different decade, a different runtime, a different undocumented format. Covering that by hand, at
the pace works are decaying, is not something a one-person team does. The comparison is not
"AI-written tool vs. hand-written tool". It is "this tool vs. no tool", while the disks keep
failing.

**Limits.** Generated code still carries generated blind spots, so anything these tools assert
about an artwork is a starting point for a conservator, never a verdict.
