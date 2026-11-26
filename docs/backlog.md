# vmctl — product backlog (designed-but-not-built)

The honest gap list surfaced by the spec↔main reconciliation, captured in prose in
**whitepaper §9/§10** and tracked here as structured, prioritized items. "Designed" = promised
in the spec/whitepaper/design-docs; "Built" = on `main`. Order is rough priority (top = highest).

_Reconciled against `origin/main` 2026-07-30 (full-repo sweep: whitepaper §9/§10, autopsy
`ROADMAP.md`, rvmc `PROGRESS.md` + design docs, evmc `CHANGELOG`, code markers). Items 1 and 3
had shipped since the previous reconciliation and were mis-tracked; several real items lived only
in design docs / PROGRESS and are folded in below._

Legend — **Status:** 🔴 not started · 🟡 partial · 🟢 mostly there (finishing touches) · **SHIPPED** (kept until the last checkbox closes).

## Headline milestone

- **M0 — first end-to-end autonomous revival on a real artwork.** 🔴 · whitepaper §10's stated
  *next milestone*. The rvmc analyst loop (read report → ordered plan → boot era machine → launch
  → check endpoints → record outcome) is wired and each stage proven individually; the full
  autonomous revival has never run E2E. This is the top gap — most of the numbered items below
  are the substrate it will exercise.

## Product gaps

| # | Gap | Status | One-line |
|---|-----|--------|----------|
| 1 | Git workspace checkpoints / save-points | 🟢 SHIPPED | create/list/restore on `main` (`779dcfc`, `savepoints.py`); only `diff` outstanding |
| 2 | Automatic timed snapshots + retention | 🔴 | only manual snapshots exist |
| 3 | Mac OS 9 golden base | 🟢 SHIPPED | clonable golden ships (`mac9-922-agent-tablet`); autostart + mouse baked — polish only |
| 4 | qemu-direct in-container backend | 🔴 | only the libvirt path runs |
| 5 | Writable SMB / virtiofs shares | 🔴 | read-only CD insert + upload only; no writable share |
| 6 | Stand-in / mock network services | 🟡 | ad-hoc per artwork; not a reusable layer (wbc is the live path) |
| 7 | Plugin bundle + registry + shared file-server | 🟡 | catalog substrate exists; exchange story unbuilt |
| 8 | Federation & platform expansion (grouped) | 🔴 | eduGAIN, secure-boot, Win64 helper, Mac OS 8/68k |
| 9 | exhibition-vm-controller → vmctl-core refactor | 🔴 | lineage repo not on the shared core yet |
| 10 | NFT-based works ("NFT holders in VMs") | 🔴 | designed (doc), not built — on-chain-identity capture + wbc ipfs/chain replay |
| 11 | First-class proxy **router** + registered ladder | 🟡 | wbc is a monolith; plugins should be first-class rungs |

Operational hardening (§H) and cross-repo backlogs (evmc §E, autopsy §A, residuals §R) are tracked below the product table.

---

## 1. Git workspace checkpoints / save-points  🟢 SHIPPED
- [x] create/list/restore — `rvmc/savepoints.py` (`class SavePoints` create/list/restore/head),
  API `rvmc/api.py:1198`, web `SavepointsTab.tsx`; landed `779dcfc` (2026-07-05).
- [ ] `diff` between save-points — the one piece of the create/list/restore/**diff** model still missing.
- **Notes:** distinct from VM disk snapshots (#2) — this is project/workspace-state versioning.
  (Backlog previously read 🔴 "zero implementation"; it predated the work and was stale.)

## 2. Automatic timed snapshots + retention  🔴
- [ ] Scheduled snapshot job
- [ ] Retention policy (keep-N / age-out)
- **Today:** only **manual** snapshots exist (`rvmc/api.py` create/list/revert/delete).
- **Missing:** timed/automatic snapshotting and a retention/pruning policy (whitepaper §10).

## 3. Mac OS 9 "golden" base  🟢 SHIPPED
- [x] Finalise autostart — two faceless agents baked (`RvmcMainApp` :9610 + `RvmcCtlApp` :9611)
  plus the 1:1 USB-tablet INIT, in a flattened boot-verified image.
- [x] Promote to a clonable golden — `mac9-922-agent-tablet-golden.qcow2` in `bases/catalog.yaml`.
- [ ] Remaining finalization polish only (PROGRESS "Open threads" still lists it — reconcile).
- **Was:** tracked as 🟢 "not yet a clonable golden (autostart TODO)" — stale; the golden clones.

## 4. qemu-direct in-container backend  🔴
- [ ] qemu-direct backend alongside libvirt
- **Today:** only the **libvirt** path runs (`config.py` `emulator` is the libvirt-domain emulator,
  not a direct-qemu backend).

## 5. Writable SMB / virtiofs shares  🔴
- [ ] SMB writable share (legacy Windows)
- [ ] virtiofs / 9p writable share (Linux)  — split per whitepaper §10
- **Today:** **read-only** on-demand CD insert + agent file-by-file pull only (`rvmc/datalink.py`);
  virtiofs/SMB appear in the docstring direction-matrix as options, no code.

## 6. Stand-in / mock network services  🟡
- [ ] Reusable, declarative mock/stand-in services layer
- **Today:** mock services are **ad-hoc per artwork**; not a layer on `main`.
- **Note:** the live proxy is the **wayback-cache-proxy** (wbc), not raw mitmproxy. Overlaps #11.

## 7. Plugin bundle + registry + shared file-server  🟡
- [ ] Plugin/tool **bundle format**
- [ ] Shared **registry** service
- [ ] Shared **file-server** for artifacts
- **Today:** `plugins/*/manifest.yaml` + a `PluginRegistry` loader (`vmctl_core.plugins`) + the
  tools-box catalog with rich metadata exist as the data-model **substrate**.
- **Missing:** the bundle format, the registry **service**, and the shared file-server that turn
  the local catalog into an **inter-institutional exchange**.

## 8. Federation & platform expansion (grouped)  🔴
- [ ] eduGAIN SSO brokering · [ ] secure-boot images · [ ] 64-bit Windows in-guest helper · [ ] Mac OS 8 / 68k
- **Today:** none built. A basket of independent future items; split out when picked up.

## 9. exhibition-vm-controller → vmctl-core refactor  🔴
- [ ] Refactor evmc onto the shared `vmctl-core`
- **Today:** the handoff *bundle* path merged (vmctl-core !6 / rvmc !12 / evmc !2), but evmc still
  runs its own Go host-controller + legacy_agent; rvmc talks to it only as an external catalog
  service (`RVMC_CATALOG_URL`, `config.py:35`). The core refactor is distinct and open.

## 10. NFT-based works — "NFT holders in VMs"  🔴
- [ ] autopsy **on-chain identity capture** — resolver ladder (identify → tokenURI → metadata →
  walk assets → provenance), pin Layer-B bytes, emit revival contracts with new source_tools
  (`ipfs_resolve` / `arweave_resolve` / `chain_replay`).
- [ ] **wbc backend generalization** — scheme-dispatched ipfs / arweave / chain-replay backends
  served from the local pinned store, fail-closed (offline guarantee).
- [ ] frozen-browser golden + prove-renders-offline; dossier handoff to Heiss's
  `media-art-conservation` skill (`git.zkm.de/MuTech/ai/agent-skills/nft-preservation`).
- **Today:** designed only — `artwork-autopsy/docs/design/nft-onchain-capture-design.md`
  (branch `design/nft-onchain-capture`). Nothing built.
- **Buildable path:** (1) EVM read-only static-image capture + IPFS pin → (2) wbc ipfs backend +
  prove-renders → (3) generative + chain-replay → (4) dossier handoff.
- **Scope fences (decisions, not code):** token *custody* stays out (identity ≠ custody);
  generative function-vs-snapshot flagged, not auto-picked; live-backend = honest partial.
- **Prereqs:** commit the wbc build source (still uncommitted); co-design the findings→dossier
  handoff with Daniel Heiss.

## 11. First-class proxy router + registered ladder  🟡
- [ ] Promote the proxy **ladder** from "YAML order inside one monolithic wbc" to a **router**
  where a plugin is a first-class rung and wbc is one rung among several; plugins declare their
  claims; per-golden hook.
- [ ] Correctness gaps (`docs/network-proxy-stack-eval.md` §3) — highest-impact: an unanswered
  request is a **silent total failure**; the router must fail loud/closed.
- **Today:** `feat/router-flip-route` (merged `f1e9454`) is the start; §4 router design + §3
  gaps remain. Overlaps #6 (a mock service becomes a router rung).

---

## §H. Operational hardening (fixes, not designed-feature gaps)

### H1. Windows golden NetBIOS-name collision  🔴
- [ ] Disable NetBIOS-over-TCP/IP (`NetbiosOptions=2`) on all 8 Windows goldens (winxp, win2000,
  win7, win7-fresh, win81, win10, win11, win98).
- [ ] Follow-up: per-realm libvirt network isolation (needs the wbc proxy + webstore gateway
  bindings at `config.py:216`/`config.py:270`/`controller.py:430` to become per-network first).
- **Root cause (verified 2026-07-30):** every golden bakes a single fixed computer name
  (winxp=`RVMCXP`, win7=`WIN7-GOLDEN`, …); clone sets only a random MAC, never renames; ALL x86
  guests share libvirt's `default` NAT (virbr0, one L2 domain, `config.py:46`). Two clones of one
  golden → duplicate NetBIOS name. Artworks only need HTTP through the proxy → NetBIOS is pure
  liability; kill it. Per-instance rename NOT recommended (reboot per clone, mutates ready-snapshot).

### H2. Projector / GUI interactive-launch  🟡
- [ ] Decide + implement how the artwork app auto-appears on the console session.
- **Problem (2026-07-30):** agent-launched GUI processes land in a non-interactive
  window station → the app runs (process alive) but its window never shows. Reliable launch is the
  `explorer.exe <path>` handoff into the interactive session, or bake the app **already running**
  into the ready-snapshot (canonical pipeline). Nothing currently autostarts the projector on boot
  — the root of the original "director app not starting."
- **Gotcha:** calling the agent `screenshot` tool against a fullscreen QXL surface hangs the
  single-lane agent; use host-side VNC capture instead. (Tie-in: §H3 self-wedge hardening.)

### H3. In-guest agent transport / multi-lane resilience  🟡 (worked around)
Design: `docs/guest-agent-transport-resilience.md` (unbuilt). Whitepaper §10: "widening the
in-guest channel beyond a single lane on modern Windows."
- [x] Symptom worked around — `DEFAULT_AGENT_LANES = 1` (`guest_bridge.py:82`) + `FILE_TOOLS`
  pinned to control lane `.0` (`guest_bridge.py:117,121`); >2 vioser ports wedge the win10/win11
  virtio-win driver.
- [ ] Root-cause fix so multi-lane re-enables (design doc):
  - [ ] heartbeat + automatic primary/fallback transport per OS class
  - [ ] TCP-`:9009`-over-isolated-e1000-mgmt-NIC fallback (survives the virtio-serial wedge)
  - [x] ~~guest-initiated HTTP outbound-poll command-queue rung~~ built 2026-07-31, removed
    2026-10-31 (never enabled in operation; rvmc routes, queue and guest client deleted)
  - [ ] independent in-guest observer/watchdog with restart authority
  - [ ] agent self-wedge hardening — split reader from a bounded per-call-timed worker pool; add
    timeouts to `reg_write` / `screenshot` / AutoIt (`rvmc_agent.py:363,370,105-127`); request-id dedup LRU
  - [ ] QMP / libvirt ultimate backstop

### H4. Stale `git.vmctl.org` references  🔴 (minor)
- [ ] Repoint dead `git.vmctl.org` URLs — `artwork-autopsy/.github/ISSUE_TEMPLATE/config.yml`
  (two live help links) + a `vmctl-deploy/deploy.sh` comment. (docs.vmctl.org itself now builds
  from its own `docs/` submodule with standalone CI, so the site freeze is resolved.)

---

## §E. exhibition-vm-controller (evmc) — its own backlog
From evmc `CHANGELOG` [Unreleased]/Planned (tracked here for cross-repo visibility; owned there):
- [ ] Mac OS 9 AppleScript monitoring scripts · [ ] Linux shell monitoring scripts
- [ ] WebSocket real-time status API · [ ] centralized multi-host logging dashboard
- [ ] automated testing framework · [ ] Docker-ize the host-controller
- [ ] VMware + VirtualBox backends · [ ] Prometheus / Grafana metrics
- (Plus §9 above: the refactor onto shared `vmctl-core`.)

## §A. autopsy — source of truth is `artwork-autopsy/docs/ROADMAP.md`
Not duplicated in detail; headline open items:
- **In progress:** corpus A/B analyst validation (deploy deferred) · web/net.art composition-hub
  module (flagged highest-leverage for the ZKM corpus) · independent re-eval honesty judge ·
  SOTA-model eval aliases (`analysis/think` · `analysis/fast`).
- **Open:** runtime-module backfill (web-first → Director/Java → classifier+fingerprint →
  ensemble AI; source of truth `runtime/runtime-catalog.yaml`) · **proactive rate-limit guard**
  (read LiteLLM tpm/rpm and guard; only reactive `max_retries`/`Retry-After` today).
- **Later (v2 ingest + fleet):** S3 + fleet embedding (KB→rvmc RAG, "create project from this
  analysis") · flux disc imaging (KryoFlux/Aaru) · live web-archive capture (Webrecorder) ·
  DMCA §1201 legal-eligibility gate · FITS-style conflict surfacing in UI · enrichment write-back.

## §R. rvmc residuals — see `docs/PROGRESS.md` "Open threads"
- [ ] **Pick a LICENSE for rvmc** (repeatedly flagged, still unresolved).
- [ ] "Report a problem" v2 — auto-capture on error, correlation-id to OWUI/MCP logs, HAR/rrweb
  session replay, repro packaging, notify + triage state.
- [ ] Deploy residuals — webstore :80 redirect sudoers allowance; wbc re-up for new archive paths;
  Firefox proxy prefs in auto-proxy; pre-spider→WARC auto-wire; SPA code-split.
- [ ] Network-monitor UI — tshark MCP tools exist, UI missing.
- [ ] Demo-clutter cleanup.

---

## Doc hygiene (tracking that lies — fix at source)
- **whitepaper §10** is stale on two lines: lists "git-backed workspace checkpoints" (shipped, #1)
  and "automatic hand-off of a verified result to the exhibition controller" (handoff bundle
  merged) as not-built. Reconcile §10 to match `main`.
- **`vmctl-internal/rvmc/backlog.md`** is a byte-identical stale duplicate of this file — delete
  or symlink so there is one source.

---

_Source: spec↔main reconciliation (drift reports), whitepaper §9/§10, autopsy `ROADMAP.md`, evmc
`CHANGELOG`, rvmc `PROGRESS.md` + design docs, and the 2026-07-30 origin/main full-repo sweep.
Update this file when an item moves status or ships; keep it in sync with §9/§10 rather than
duplicating detail._
