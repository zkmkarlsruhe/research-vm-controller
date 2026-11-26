# Guest-agent control-plane transport resilience — evaluation + dual-pipeline design

Status 2026-11-26: historical evaluation, superseded by VA1. The current controller uses
`vmctl_core.agentwire` for vioser, direct TCP 9009, and backend sockets. The JSON/HTTP
adapters, TCP helper, tokens, and outbound polling described below are not supported.
The current wire and catalog are defined in vmctl-guest-agent's `CONTRACT.md`.

Scope: the **control plane** only — how the `rvmc` host controller sends commands to,
and gets results from, the in-guest agent ("agentbox" / `rvmc_agent`): `guest_call`,
`guest_screenshot`, `reg_write`, install-CA, configure-proxy, read event-log, run
command, etc. The **data plane** (guest ↔ web/plugin proxy, the wbc router/ladder) is a
separate evaluation and is only referenced where the two planes touch
(`wbc_apply_guest_proxy` drives the guest _through_ this control plane;
`vmctl_core/network_config.py` is a data-plane contract, out of scope here).

**Status 2026-10-31:** rung F (HTTP outbound poll, §4.10) was built and then removed. rvmc
no longer has the poll routes, `rvmc/poll_queue.py` or the poll fallback in `guest_call`, and
guest-agent 0.6.13 drops `--poll`. The sections on rung F are kept as design history.

Every claim is cited `file:line`. Claims are tagged **[V]** verified from code /
**[I]** inferred (design reasoning or behaviour not directly asserted in code).

---

## 1. Current transport, end to end

### 1.1 The call path (x86 vioser guest — the common case)

`controller.guest_call(instance_id, tool, **args)`
(`rvmc/controller.py:1486`) →
resolves the wire endpoint via `_agent_endpoint(inst)` (`rvmc/controller.py:1444`) →
`guest_bridge.guest_call(endpoint, tool, ...)` (`rvmc/guest_bridge.py:256`) →
`resolve_lane_endpoint` routes the tool to a pool lane socket (`guest_bridge.py:167`) →
`guest_rpc` serializes per-endpoint and connects (`guest_bridge.py:225`) →
`_connect` opens the AF_UNIX socket libvirt bound for the vioser channel
(`guest_bridge.py:199`) → libvirt forwards the bytes across the **virtio-serial**
port into the guest → the in-guest `rvmc_agent` reader thread for that port reads the
line, dispatches, writes the reply (`guest-agent/rvmc_agent.py:809` `serve_virtio`) →
reply travels back the same socket → `guest_call` unwraps the MCP-shaped result
(`guest_bridge.py:270-283`). **[V]**

`_agent_endpoint` returns one of three transports (`rvmc/controller.py:1444-1467`) **[V]**:
- **vioser unix socket** `<state>/agent-sock/<domain>.sock` when libvirt bound it
  (`agent_channel` guests) — the default x86 path;
- a **legacy-TCP helper** unix socket for TCP-only guests (see 1.5);
- a raw **`(guest_ip, 9009)` TCP tuple** as clean fallback (pristine XP on rtl8139
  before drivers, or when the helper can't bind).

Mac OS 9 does **not** reach this path: `guest_call` branches to `mac9_guest_call`
(`controller.py:1493-1503`) which POSTs plain HTTP JSON-RPC to
`http://<guest_ip>:9610/rpc` (`guest_bridge.py:314` `mac9_guest_call`), with a ctl
failsafe on `:9611` (`guest_bridge.py:311`, fallback at `controller.py:1532-1536`). **[V]**

### 1.2 Wire framing (`rvmc_wire` + the agent)

- One request = **one newline-terminated JSON-RPC 2.0 line**, method `tools/call`,
  params `{name, arguments}` (`guest-agent/rvmc_wire.py:31,34-42`; the single canonical
  encode is `rvmc_wire.encode`, `rvmc_wire.py:58-62`). The host side builds the same
  frame inline in `guest_rpc` (`guest_bridge.py:237-246`). **[V]**
- The agent reads lines, dispatches on `method` (`initialize` / `ping` / `tools/list`
  / `tools/call` / `notifications/*`), and replies with a JSON-RPC result or error
  (`rvmc_agent.py:604-643` `handle`/`process_line`). Tool output is wrapped MCP-shaped:
  `{content:[{type:"text"|"image", ...}], isError}` (`rvmc_agent.py:590-601`). **[V]**
- High-byte (MacRoman) paths and raw backslashes are carried via base64 `*_b64` args so
  they round-trip through JSON exactly once (`rvmc_wire.py:65-83`, docstring
  `rvmc_wire.py:1-23`). **[V]**
- Chunked/windowed `read_file`/`write_file` (offset + eof) let the controller pull/push
  files above the 1 MB single-line ceiling (`rvmc_agent.py:290-345`). **[V]**

### 1.3 The single-client constraint + per-lane serialization + connect-retry

- The libvirt virtio-serial channel socket **accepts only ONE client at a time**;
  concurrent callers collide on `connect()` with `EAGAIN` — the intermittent "cannot
  reach guest agent" (`guest_bridge.py:179-184`). **[V]**
- Mitigations, all host-side (`guest_bridge.py`):
  - **Per-endpoint lock** (`_lock_for`, `guest_bridge.py:190-197`; taken in `guest_rpc`,
    `:230`). Endpoint == per-lane socket path, so different lanes have different locks →
    no cross-lane head-of-line blocking (`:226-229`). **[V]**
  - **Connect-retry while busy / guest not ready**: retryable errno set
    `{EAGAIN, EWOULDBLOCK, EBUSY, ECONNREFUSED}` (`:187`), backoff-retry loop until the
    per-call deadline (`_connect`, `:211-222`). **[V]**
  - **Connect-per-RPC**: every call opens, sends one line, reads one line, closes
    (`guest_rpc`, `:230-253`). There is **no persistent session** and no in-flight
    request state on either side. **[V, load-bearing for §4 failover]**

### 1.4 Lanes per golden image — host XML vs guest driver

- The agent channel is a **pool of independent single-client vioser lanes**: `.0`
  control, `.1` drive, `.2..N-1` worker pool (`guest_bridge.py:9-28`, `:60-62`;
  emitted by `vmctl_core/clone.py:158-166`). Tool→lane routing:
  `CONTROL_TOOLS`/`FILE_TOOLS`→.0, `DRIVE_TOOLS`→.1, everything-else (heavy + unknown)→
  worker pool round-robin (`lane_for_tool`, `guest_bridge.py:136-153`). **[V]**
- **The pool is capped at 1 lane by default** (`DEFAULT_AGENT_LANES = 1`,
  `guest_bridge.py:64`; mirrored `clone.py:175`). Reason, verified in-tree:
  **exposing >2 virtio-serial ports WEDGES the modern virtio-win driver (win10/11)** — a
  `read_file` reply stalls once the guest serves 3+ ports concurrently; win11 pull
  "fails at 8 ports, works byte-identical at 1; still timed out at 2" (verified
  2026-07-18) (`guest_bridge.py:54-59`, `clone.py:170-174`). winxp/win7 (older driver)
  and Linux tolerate 8 (`guest_bridge.py:58-59`). **[V]**
- The pool is widened only via env `AGENT_LANES` (`guest_bridge.py:67-73`,
  `clone.py:183-193`); host N and guest-exposed N need not match — a missing worker-lane
  socket **`.0`-falls-back at connect time** (`resolve_lane_endpoint`,
  `guest_bridge.py:167-176`). Lane `.0` keeps the bare `<domain>.sock` for back-compat
  (`lane_sock_path`, `guest_bridge.py:156-164`; `clone.agent_lane_socks`, `:196-214`). **[V]**
- Domain XML: one virtio-serial controller = 31 usable ports (`clone.py:179-180`); the
  template emits the qemu-ga channel `org.qemu.guest_agent.0` **plus** N agent lanes
  `de.zkm.rvmc.agent.{i}`, spilling to a second controller if the total exceeds one
  (`templates/domain.xml.j2:264-291,319-345`). With `AGENT_LANES=1` the default emits
  **qemu-ga + one agent lane = 2 virtio-serial ports total** (`domain.xml.j2:271`). **[V]**
- The guest agent auto-detects which lanes exist (`--lanes`), one reader thread per
  lane, and degrades to `.0` alone on an old single-channel domain
  (`rvmc_agent.py:861-908`; service unit `guest-agent/rvmc-agent.service:11`). **[V]**

### 1.5 Non-vioser tiers

- **Legacy-TCP** (win2000 / win98 / IRIX, and pristine XP before drivers): base declares
  `agent:true`, `hw.agent_channel:false`, `hw.virtio_serial:false`
  (`controller._is_legacy_tcp`, `:1385-1396`; `catalog.py:81,83`). The agent listens
  TCP-only on `:9009` (`rvmc_agent.py:918-921`; config `agent_tcp_port`,
  `rvmc/config.py:57`). The controller fronts each instance with a per-instance
  **`TcpHelper`** (`rvmc/tcp_helper.py`) that binds the SAME vioser-convention AF_UNIX
  socket and forwards NDJSON line-for-line to the guest TCP port
  (`tcp_helper.py:1-39,111-167`), so `guest_call` stays byte-identical (lane routing,
  per-lane lock, `.0` fallback all still apply — `tcp_helper.py:20-30`). Optional shared
  secret injected here and enforced by the agent **on TCP only**
  (`tcp_helper.py:118-126`; `rvmc_agent.py:56-57,604-612`; config `agent_tcp_token`,
  `config.py:60-62`). **[V]**
- **Containment (removed 2026-10-31)**: the isolated host-only mgmt/control NIC
  (`hw.mgmt_nic` / `hw.control_nic`, network `rvmc-mgmt`, `control_ip()`), the
  `TransportSelector`/`HealthPoller` failover and the dead-lane TCP pin described in §4
  were removed from vmctl-core and rvmc: no golden ever set the flag, the bridge never
  carried traffic, and the pin only cost a 4 s TCP probe per transport error on
  vioser goldens without a listener. §4 below is kept as the design record.
- **Mac OS 9**: faceless MacPython HTTP agent on `:9610` (+ `:9611` ctl failsafe) over
  the libvirt NAT (`guest_bridge.py:295-345`; `README.md:31-52`). **[V]**
- Per-OS `agent_transport()` declarations: `vioser` for linux / win7 / win-modern
  (`guestos/modules/{linux,windows_7,windows_modern}.py`), `tcp` for XP (post-driver
  vioser) / macOS X Tiger, `http`/tcp for mac9 (`windows_xp.py:55-58`,
  `mac_os_x.py:77-80`, `mac_os_9.py:83-86`). **[V]**

### 1.6 Guest-side service lifecycle

- Linux golden: systemd unit `rvmc-agent.service`, `ExecStart …rvmc_agent.py --lanes`,
  `Restart=always`, `RestartSec=3`, `After=multi-user.target`
  (`guest-agent/rvmc-agent.service`). Each reader tolerates its port not existing yet
  and retries (`serve_virtio` reconnect loop, `rvmc_agent.py:809-836`). **[V]**
- Windows golden: **NOT a service** — autostart via `HKLM…\Run` + autologon into the
  **interactive session** (session-0 can't see the desktop, needed for AutoIt/
  screenshot) (`README.md:16-29`). Consequence: the agent comes up only **after
  interactive login**, later than qemu-ga (session 0) — see cold-start ordering, §4. **[V]**
- The agent runs **vioser lane(s) AND a TCP listener concurrently** (daemon threads),
  each an auto-reconnecting loop (`rvmc_agent.py:32-35,910-928`). **[V — load-bearing:
  the in-guest agent is ALREADY dual-transport; failover is a host-side endpoint choice.]**

> Note: `rvmc/agent.py` is **not** transport — it is rvmc's own pydantic-ai LLM loop
> that _calls_ these `guest_*` tools (`rvmc/agent.py:1-22`). Its system prompt's
> "Windows 10/11: the in-guest agent is SINGLE-LANE — guest calls serialize"
> (`agent.py:81-82`) is the user-facing statement of the §1.4 cap.

---

### 1.7 Heartbeat and reachability (implemented, 2026-11)

The controller's heartbeat thread (`agent_heartbeat_interval`, default 10 s) sends one raw
`ping` per running instance and records the result in `AgentHealth` (`last_ok`, `rtt_ms`,
`misses` in a row). Rules (`controller._ping_budget`, `_agent_state`):

| Guest OS label | Ping deadline | "slow" above |
|---|---|---|
| `mac*`, `system-*` (emulated PPC/68k) | 15 s | 3000 ms |
| everything else | 4 s | 1000 ms |

- The pings of one pass run concurrently (one worker per instance, max 16), so a silent
  slow-tier guest does not delay the others; a pass lasts as long as its slowest ping.
- The heartbeat waits at most 2 s for a lane other calls hold. A busy lane records neither
  ok nor miss.
- `state`: `unreachable` when the agent never answered or missed
  `agent_unreachable_misses` (default 3) pings in a row; `slow` when it answers but has
  1..N-1 misses since the last answer or its round trip is above the per-OS threshold;
  else `ok`.
- `GET /api/v1/instances/<iid>/guest` returns `state` and keeps `reachable`
  (= `state != "unreachable"`). Its own fresh ping is capped at 4 s; on a slow tier a
  timeout of that short ping does not count as a miss (the heartbeat's full deadline
  decides). `?probe=1` sets `state` from the live `system_info` result.
- The instance view (`GET /instances`, `GET /instances/<iid>`) carries `agent`
  (`ok`/`slow`/`unreachable`, `null` while stopped, agentless or not yet polled) from the
  store, without a guest round trip. The SPA shows it as a badge on the VM card and the
  VM page.
- Legacy-TCP guests: `guest_rpc` stamps its own deadline on frames to a `TcpHelper` lane
  (`rvmc_deadline_s`, removed by the helper before the guest), so the helper waits for the
  guest as long as the caller does, capped at 315 s (290 s exec ceiling + margin). Frames
  without it keep the 120 s backstop. vioser and q800 frames are unchanged.

## 2. Wedge / failure taxonomy

For each: **trigger**, **how detected today**, **host state left**.

| # | Wedge / unreachable mode | Trigger | Detected today | Host state |
|---|---|---|---|---|
| W1 | **virtio-win driver wedge** | win10/11 guest serves 3+ vioser ports; a reply stalls on any lane (`guest_bridge.py:54-59`) | Only as a per-call **timeout** → `GuestAgentError` (`guest_rpc`, `:250-251`). No driver-level signal. | Call fails; retry hits the SAME wedged driver. **This is the primary failure the user wants a fallback for.** |
| W2 | **Single-client contention** | Two callers race `connect()` on one lane → `EAGAIN` (`:179-184`) | Per-endpoint lock + connect-retry usually absorbs it (`:187,211-222`) | Recovered transparently unless the lane is truly wedged (then W1/W3). |
| W3 | **Hung in-guest handler** blocks the lane | A tool body hangs (e.g. `run_shell` on a stuck child, blocked AutoIt) holding that reader thread | Per-call `rpc_timeout` fires host-side (`guest_rpc`, `:250-251`); guest thread stays blocked | Host frees, but the LANE stays occupied by the hung handler; subsequent calls on it time out until the guest thread returns or the agent restarts. Other lanes unaffected (separate threads) — but with `AGENT_LANES=1` there IS only lane `.0`. **[V/I]** |
| W4 | **Guest not booted / agent not up** | VM starting, or Windows agent waiting on interactive login (`README.md:16-29`) | Socket-missing raises immediately ("VM has no agentbox / not running", `guest_bridge.py:208-209`); or connect-retry until deadline (`:211-222`); `guest_status` returns `{reachable:false}` (`controller.py:1557-1563`) | Clean "unreachable"; caller must poll. |
| W5 | **Stale socket after VM restart** | libvirt rebinds the vioser socket / a new DHCP lease changes the guest IP | vioser: `_connect` retries then fails. TCP tier: `_ensure_tcp_helper` rebuilds the helper when `guest_ip` changed (`controller.py:1418-1421`); `.exists()` check on the vioser socket (`:1461-1463`) | vioser path can dial a stale/rebound socket until retry deadline; TCP path self-heals on lease change. **[V]** |
| W6 | **Long call starves lane `.0`** | With one lane, a heavy `run_shell`/`read_file` holds `.0`; status polls queue behind it | `guest_status` uses a short 4 s timeout on the control lane (`controller.py:1543-1563`); with `AGENT_LANES>1` heavy calls route off `.0` (`lane_for_tool`) | With the default 1-lane cap, status/polls block behind the heavy call → looks wedged though the guest is fine. **[V/I]** |
| W7 | **TCP tier: guest NIC down / lease gone** | Legacy-TCP or pristine-XP guest loses its lease, or `guest_ip()` returns None | `_agent_endpoint` raises "agent unreachable: … guest IP unknown" (`controller.py:1455-1456`); helper.forward returns a synthesized `-32000` error (`tcp_helper.py:129-139`) | Clean error; no automatic switch to any other channel. **[V]** |
| W8 | **mac9 HTTP agent down** | MacPython app crashed / not up | `mac9_guest_call` raises `GuestAgentError`; falls back to `:9611` ctl failsafe **for `read_file`/`exec` only** (`controller.py:1530-1536`) | Partial fallback exists for two tools; everything else fails. **[V]** |

**Cross-cutting gap [I]:** every detection is a **per-call timeout**. There is no
standing heartbeat, no notion of "primary is wedged, switch to fallback", and (except
the legacy-TCP helper rebuild on lease change and the mac9 `:9611` two-tool fallback) no
automatic reestablishment over an independent channel. That is exactly the missing piece.

---

## 3. Independence analysis for a fallback

The hard requirement: **whatever wedges the primary must NOT wedge the fallback.** The
worst primary wedge (W1) is a fault in the **virtio-win virtio-serial driver**. So the
decisive axis is: *does the candidate share the virtio-serial driver / the same single
in-guest process?*

| Candidate | Shares virtio-serial driver? | Needs in-guest cooperation? | Per-OS feasibility | Carries | Independence verdict |
|---|---|---|---|---|---|
| **A. TCP / WS over the guest NIC** (agent already serves `:9009`, `rvmc_agent.py:918-921`; host reaches it via the raw tuple or `TcpHelper`) | **No** — NIC driver (e1000/NetKVM) is a different driver than virtio-serial | Yes (same `rvmc_agent` process, different listener thread) | All OS with a NIC + a driver. win10/11: **survives W1** (NIC ≠ vioser). Prefer **e1000** NIC for the mgmt leg → zero virtio dependency. | **Full command set** (identical wire) | **Strong.** Different driver, different socket family, same agent binary. Only shared point: the agent PROCESS (so W3-if-process-dead is shared — but W1/W2/W5/W6 are not). |
| **B. virtio-vsock** | **Effectively yes** — vsock is another virtio device on the same virtio stack; a wedged virtio-win is likely to take it too | Yes (needs a guest vsock listener; no win-XP/9x driver) | Linux/modern only; **no legacy-Windows / PPC path** | Full | **Weak** for the W1 case; and no legacy coverage. Reject. |
| **C. A 2nd independent virtio-serial port** | **Yes** — same driver; this is literally what W1 forbids on win10/11 (`guest_bridge.py:54-59`) | Yes | win7/xp/linux tolerate ≥2 ports; win10/11 do NOT | Full | **Reject for win10/11** (shares the wedging driver). Viable only on win7/xp/linux, and even there not driver-independent. |
| **D. qemu-ga / QMP guest-exec** (already wired: `_agent` + `guest_ping`/`guest_exec`/`guest_file_*`, `libvirt_backend.py:45-48,465-534`; channel `org.qemu.guest_agent.0`, `domain.xml.j2:319-322`) | **Yes** — `org.qemu.guest_agent.0` is a virtio-serial channel too | qemu-ga service (NOT the rvmc agent — different process, session 0) | Where qemu-ga exists (win7+, Linux; not classic mac9; win2000/98 uncertain) | **Subset**: run a program, read/write a file, ping. No screenshot/keys/AutoIt. | **Partial.** Independent of the rvmc PROCESS (great for W3 + as a health probe + bootstrap), but shares the virtio-serial DRIVER → does **not** reliably survive W1. Use as detector/bootstrap, not the primary W1 fallback. |
| **E. Host-side QMP / libvirt** (`screenshot` via virsh, `libvirt_backend.py:335-344`; `send_key`, `:361-364`; `input-send-event`, `controller.py:1994-2036`; `reset`, `libvirt_backend.py:80-82`; VNC `pointer_abs`, `controller.py:2038+`) | **No** — hypervisor-side, no guest driver at all | **None** — zero in-guest cooperation | **All** guests, always, from domain define | **Minimal**: see (screendump/VNC), blind input (sendkey/mouse), power (reset). No structured tools. | **Total independence** — the ultimate backstop when BOTH agent channels are dead. Can see + drive + reboot, but can't `reg_write`/read a file structurally. |
| **F. HTTP outbound POLL** (guest-initiated: agent/helper GETs a host command queue at `http://192.168.122.1:8000/…` and POSTs results) — **new** | **No** — rides the NIC + a plain outbound HTTP client (stdlib `urllib`, already used by the mac9 path, `guest_bridge.py:308,323-330`) | Yes, but only an **outbound** socket — no listener the guest must expose | **Widest of all agent paths**: any OS with a TCP/HTTP stack and NO ability to accept inbound (locked-down XP/2000/98 firewalled, no-vsock, no-listen). Reuses the `:9610` HTTP contract shape. | **Control + unwedge subset** (poll interval bounds latency; fine for commands/health, **not** screenshot streaming) | **Strong + most-available.** Survives W1 (NIC≠vioser), inbound-blocked guests, and NAT asymmetry (outbound only). Lowest, always-reachable rung. Needs auth (below). |
| **G. Observer / watchdog** (a SECOND, minimal in-guest process, own service/task, own transport — reports liveness to a host webhook and pulls unwedge/restart/switch) — **new** | **No** — separate process; use rung F (outbound HTTP) as its transport so it shares nothing with the main agent | Yes, but a **different process** than `rvmc_agent` | Any OS that can run a second autostart entry (Win Run key / scheduled task / a 2nd systemd unit). | **Tiny meta command set** (restart-agent / kill-runaway / switch-channel / ping) | **Survives a main-agent wedge** (own process + own transport). The in-guest analog of the QMP backstop; can restart the agent from inside. |

The candidates form a **ladder**, dialed by how much of the guest is still working —
each rung independent of the rung above it:

1. vioser lane `.0` (primary, richest, fastest) —
2. TCP `:9009` over the isolated e1000 mgmt NIC (full toolset, driver-independent) —
3. **HTTP outbound poll (F)** (control subset; survives inbound-blocked + NAT-asymmetric
   + vioser-wedged guests; always reachable because it is guest-initiated OUTBOUND) —
4. **observer/watchdog (G)** (a second in-guest process that can restart/flip the main
   agent) —
5. QMP / libvirt (E) (zero in-guest cooperation; see + blind-drive + reset).

**HTTP-poll (F) auth [I]:** the queue endpoint lives on the shared NAT
(`192.168.122.0/24`, `config.py:110,216`), so any guest could forge another's poll.
Every poll/POST MUST carry the same trust proof the host already mints — reuse the
per-VM `agent_tcp_token` (`config.py:60-62`; injected today by `TcpHelper`,
`tcp_helper.py:118-126`) and/or the `proxy_secret` (`config.py:102`). The host binds the
queue per-instance (path or token keyed to the domain) and rejects a token that doesn't
match the caller's lease. rvmc already runs an HTTP API on `:8000` (`config.py:65-66`,
bind widened to the gateway for the guest-facing queue), so F adds a small authenticated
command-queue route, not a new server.

### Recommended PRIMARY + FALLBACK per OS class

| OS class | PRIMARY | FALLBACK (independent) | LAST-RESORT (always available) | ULTIMATE BACKSTOP |
|---|---|---|---|---|
| **win10 / win11** | vioser lane `.0` | **TCP `:9009` over an isolated e1000 mgmt NIC** (A) — the only agent path that survives the virtio-serial driver wedge W1 | **HTTP outbound poll (F)** + observer (G) | QMP/libvirt (E): screendump + input-send-event + reset |
| **win7 / xp(post-driver) / linux** | vioser lane `.0` | TCP `:9009` over mgmt NIC (A). (A 2nd vioser port (C) works here but is not driver-independent — keep A.) | HTTP outbound poll (F) + observer (G) | QMP/libvirt (E) |
| **win2000 / win98 / xp-pristine** | TCP `:9009` via `TcpHelper` (already the only tier) | (no virtio at all) — **HTTP outbound poll (F)** is the best fit for these locked-down/no-listen boxes; qemu-ga (D) if present | HTTP outbound poll (F) + observer (G) | QMP/libvirt (E) |
| **macOS X Tiger** | TCP `:9009` | HTTP outbound poll (F) | HTTP outbound poll (F) | QMP/libvirt (E) + VNC `pointer_abs` |
| **Mac OS 9** | HTTP `:9610` | **ctl failsafe `:9611`** (already exists, `guest_bridge.py:311`, `controller.py:1532-1536`) — generalize it beyond `read_file`/`exec` | HTTP outbound poll (F), if the MacPython app can GET | QMP/VNC (E) |

Key independence finding **[V/I]**: qemu-ga (candidate D) is **already fully wired** but
rides the SAME virtio-serial driver as the rvmc lane, so it is **not** a valid fallback
for the exact win10/11 wedge the user is fixing. The truly independent agent fallback is
**TCP over a separate (e1000) NIC**; the truly independent no-cooperation backstop is
**QMP/libvirt**. Mac OS 9 already ships a working dual-agent precedent (`:9610` + `:9611`).

---

## 4. Dual-pipeline design (the core ask)

### 4.1 The enabling fact

The in-guest `rvmc_agent` **already serves the primary vioser lane(s) AND a TCP listener
at the same time**, as independent daemon reader threads
(`rvmc_agent.py:32-35,910-928`). And every call is **connect-per-RPC with no session
state** (`guest_bridge.py:225-253`). Therefore a "dual pipeline" needs **no new in-guest
switch protocol**: the agent is symmetric across transports; failover is a **host-side
choice of which endpoint `_agent_endpoint` returns** (`controller.py:1444-1467`). This is
what keeps the design implementable inside the existing `guest_bridge` / `rvmc_wire`
abstractions. **[V for the facts; I for the conclusion]**

### 4.2 What must be added

1. **A real second channel per vioser golden.** Bake the Windows/Linux agent with BOTH
   `--lanes` and `--port 9009` (already supported, `rvmc_agent.py:910-921`) and give the
   golden an **isolated e1000 mgmt NIC** (`hw.mgmt_nic`, `catalog.py:84-88`; today only
   legacy-TCP bases set it). e1000 (not virtio-net) guarantees the fallback NIC driver is
   independent of the wedged virtio-serial driver. The existing `TcpHelper`
   (`tcp_helper.py`) already fronts a TCP agent as a vioser-shaped unix socket, contains
   it to 10.77.0.0/24, and injects the shared token — reuse it unchanged.

2. **A standing health/heartbeat + wedge detector** (host-side, per instance). Poll on a
   cadence with a short deadline:
   - primary liveness: `system_info` on lane `.0`, 4 s (the pattern `guest_status`
     already uses, `controller.py:1543-1563`);
   - independence oracle (is the GUEST alive vs. is only the CHANNEL wedged?):
     `backend.guest_ping()` (qemu-ga, `libvirt_backend.py:465-470`) and/or a VNC
     framebuffer-delta / QMP query. qemu-ga answering while lane `.0` times out ⇒ **W1/W3
     channel wedge** (not a dead guest) ⇒ fail over. Both dead ⇒ guest down/rebooting ⇒
     do NOT fail over; wait/reset.
   - Declare "wedged" only after **K consecutive** primary timeouts (hysteresis) to avoid
     flapping on a single slow heavy call (W6).

3. **A per-INSTANCE active-transport selector + mutex.** Today `_ENDPOINT_LOCKS` is
   per-endpoint (`guest_bridge.py:185-197`) — two DIFFERENT transports have different
   locks, so nothing serializes a primary call against a fallback call. Add a
   per-instance `active_transport` (`primary`/`fallback`) and a per-instance lock so a
   failover **quiesces the primary before activating the fallback** — this is the
   split-brain guard (§4.4).

4. **Failover + reestablishment**: on "wedged", the selector flips `active_transport` to
   `fallback`; `_agent_endpoint` then returns the `TcpHelper` socket instead of the
   vioser socket. No guest message is sent (the agent already listens on both). Recovery:
   keep probing the primary in the background; flip back after **K consecutive** primary
   successes (hysteresis).

### 4.3 In-flight calls across a switch (idempotency / dedup)

Because a call is one request→one response with no session, a call outstanding on the
wedged primary that never returned must be **re-issued on the fallback**. But the host
cannot know whether it executed before the reply was lost (a `reg_write`/`run_shell` may
have landed). So:

- **Reads are safe to auto-retry across the switch**: `system_info`, `screenshot`,
  `read_file`, `list_*`, `list_windows`, `reg_read` — idempotent by nature.
- **Mutations are NOT auto-safe**: `run_shell`, `python`, `write_file(offset)`,
  `reg_write`, `install_from_cd`, `kill_process`. Re-issuing can double-execute.
- Two options:
  - **(a) Cheap now:** auto-retry only the idempotent set across a failover; for a
    mutation, surface a `GuestAgentError` that says "primary wedged mid-mutation, failed
    over — re-issue explicitly". Callers/`agent.py` already adapt to tool errors as data.
  - **(b) Correct target:** add a small **request-id dedup LRU** in `rvmc_agent`
    (`handle`/`process_line`, `rvmc_agent.py:604-643`): the host stamps a stable
    `client_req_id`; the agent caches `id→response` and returns the cached result on a
    re-issue instead of re-executing. This makes mutation failover safe. Requires a
    guest-agent rebake, so land it at the next golden refresh.

### 4.4 Split-brain avoidance

The agent's vioser and TCP reader threads share NO tool-level lock
(`rvmc_agent.py:809-836` vs the `_TCP` handler `:647-656`), so two simultaneous mutations
— one per transport — could interleave inside the guest. The host must therefore
**drive exactly one transport at a time**: the per-instance transport mutex (4.2 item 3)
ensures the failover path takes the lock, drains/ër marks the primary inactive, and only
then routes new calls to the fallback. The passive standing HEALTH probe on the OTHER
channel is read-only (`system_info`/`guest_ping`), so it can run concurrently without a
mutation race. **[I]**

### 4.5 One logical agent over two transports

Present a single `guest_call(instance_id, tool, ...)` (unchanged public surface,
`controller.py:1486`). Internally it asks the selector for the current endpoint, takes
the per-instance transport lock, and dials. All existing lane routing / per-lane locking
/ `.0` fallback still apply because both transports terminate as vioser-shaped unix
sockets (vioser directly; TCP via `TcpHelper`, `tcp_helper.py:20-30`). Callers,
`wbc_apply_guest_proxy` (`controller.py:562`), `wbc_install_guest_ca`
(`controller.py:699`), and `rvmc/agent.py` need **no change**. **[I]**

### 4.6 Cold-start ordering

Availability order at boot **[V for the facts, I for the ordering]**:
1. **QMP/libvirt (E)** — from domain define, always (`libvirt_backend.py:80,335,361`).
2. **qemu-ga (D)** — once the guest OS + qemu-ga service (session 0) are up
   (`guest_ping`, `:465-470`) — earlier than the Windows rvmc agent.
3. **rvmc agent primary (vioser)** — Windows: only **after interactive login** (HKLM Run
   + autologon, `README.md:16-29`); Linux: after `multi-user.target`
   (`rvmc-agent.service:3`).
4. **rvmc agent fallback (TCP `:9009`)** — after a DHCP lease on the mgmt NIC + agent up.

Cold-start policy: use QMP + qemu-ga to confirm the guest is alive and (if needed)
bootstrap the agent files (the README already bootstraps via qemu-ga,
`README.md:27-29`), then **promote to the rvmc agent as primary once `system_info`
answers**. Until then, `guest_status` correctly reports `{reachable:false}`
(`controller.py:1557-1563`).

### 4.7 Design options + recommendation

- **Option A — host-side endpoint reselection over the already-dual agent (minimal).**
  Add mgmt-NIC + TCP fallback to vioser goldens, the health poller, the per-instance
  selector/mutex, hysteresis. Reuses `TcpHelper` and the agent's existing dual-serve.
  No guest-agent code change. Trade-off: mutation failover is "re-issue explicitly"
  (§4.3a). **Cheapest; ships on today's agent.**
- **Option B — A + request-id dedup LRU in `rvmc_agent` (§4.3b).** Makes mutation
  failover safe. Trade-off: guest rebake across all goldens. **Recommended target state.**
- **Option C — qemu-ga as the fallback command/file subset (no NIC, no rebake).** Route
  the fallback through the already-wired `guest_exec`/`guest_file_*`
  (`libvirt_backend.py:472-534`). Trade-off: qemu-ga rides the SAME virtio-serial driver
  → does **not** survive W1 (the main case); only helps W3 (dead rvmc process, live
  qemu-ga). Also a smaller tool subset (no screenshot/keys). **Use as a complementary
  health detector + bootstrap, not as the win10/11 fallback.**

**Recommendation:** ship **Option A** now (isolated e1000 mgmt NIC + host-side selector
using the existing dual-serve agent and `TcpHelper`); fold in **Option B**'s dedup cache
at the next golden rebake. Keep **qemu-ga (C)** as a second liveness oracle + bootstrap,
and **QMP/libvirt (E)** as the always-present backstop that can see, blind-drive, and
reset when BOTH agent channels are dead. For Mac OS 9, generalize the existing
`:9610`/`:9611` pair from a two-tool fallback into the same selector model. Add the
**HTTP outbound poll (§4.10)** as the always-available lowest rung and an **observer
watchdog (§4.9)** as the in-guest restart authority — together they close the gap where
the guest is up but every inbound agent channel is wedged.

### 4.8 Hardening the agent against SELF-INFLICTED wedges (core requirement)

Today the agent can wedge **itself**, and with the default single lane that also kills
the only control channel. Enumerated from the code:

- **SW1 — the reader thread executes handlers inline.** `serve_virtio` reads a line and
  calls `process_line → handle → _call → TOOLS[name](args)` **in the reader loop**
  (`rvmc_agent.py:826-830`); same for `_TCP.handle` (`:648-656`) and `serve_stdio`
  (`:839-846`). So a slow/hung handler blocks that lane's reader entirely — no further
  request (including a health `ping`) is read until it returns. **[V]**
- **SW2 — handlers with NO timeout.** `t_run_shell`/`t_python` bound the child with
  `communicate(timeout=…)` + `_kill_tree` (`rvmc_agent.py:162-174,552-575`), but
  `t_reg_write` (`:363-367`), `t_screenshot` (`:370-395`), and every AutoIt tool
  (`_autoit` calls `.communicate()` with **no timeout**, `:105-127`) can block
  indefinitely (a stuck `reg`, a hung AutoIt wizard-walk, a GDI capture stall). **[V]**
- **SW3 — unbounded reply size.** A screenshot / large `read_file` reply is multi-MB and
  written in one `_lane_write` loop (`rvmc_agent.py:789-806`); a slow/half-open vioser
  or TCP peer stalls the write and thus the whole reader thread until it drains. **[V]**
- **SW4 — a bad frame can kill a reader for good.** Guarded already for non-dict JSON
  (`process_line:641-642`) and narrow `IOError` (`serve_virtio:831`), but an unexpected
  exception type escaping `_call`'s `except Exception` (`:595-596`) is the only backstop
  — anything outside it (e.g. in framing) ends the thread. **[V/I]**

**Design — separate the transport from execution so one bad call can NEVER block the
transport or the heartbeat** (concrete changes, within the existing
`rvmc_agent.py`/`rvmc_wire.py` structure) **[I]**:

1. **Reader ≠ worker.** In `serve_virtio` / `_TCP` / the poll client, the reader thread
   ONLY frames lines and enqueues `(req_id, method, params, reply_fn)` onto a **bounded
   work queue**, then immediately loops to read the next line. A small **worker pool**
   (N threads, N≈2-4) drains the queue and runs `_call`. The reply is written back by
   whichever transport the request arrived on (carry a `reply_fn`/lane handle in the work
   item). This is the same reader/worker split the host pool already models
   (`guest_bridge.py:112-133`) — mirror it in-guest.
2. **Per-call hard timeout with abort.** Wrap `_call` with a watchdog: each tool declares
   (or inherits a default, e.g. 30 s) a hard deadline; on expiry the worker abandons the
   call, returns a `{isError:true, timed_out:true}` frame, and — for subprocess tools —
   `_kill_tree`s the child (already available, `rvmc_agent.py:85-103`). Give
   `t_reg_write`, `t_screenshot`, and `_autoit` explicit timeouts (they have none today).
3. **Bounded queue + shed load.** When the work queue is full (a flood or a stuck
   worker), the reader replies `{isError:true, busy:true}` immediately rather than
   blocking — the transport stays live and the host sees a fast, honest "busy" instead of
   a wedge (turns W3/W6 into a graceful signal).
4. **A dedicated heartbeat lane that bypasses the worker pool.** `ping` / `system_info`
   are answered **directly in the reader** (they are cheap and side-effect-free), so the
   health path stays responsive even while every worker is stuck on a runaway handler.
   This is the in-guest complement to the host's short-timeout `guest_status`
   (`controller.py:1543-1563`).
5. **Cap reply size + non-blocking writes.** Enforce a max frame; page anything larger
   (the chunked `read_file` protocol already exists, `rvmc_agent.py:290-315`). Bound the
   `_lane_write` with a deadline so a half-open peer can't pin the writer forever.

Net effect: the transport reader and the heartbeat are decoupled from handler execution;
a single hung/slow/oversized call can burn a worker slot but can **never** block the lane
or the heartbeat — the host's §4.2 detector then sees "busy/one-worker-stuck", not a dead
channel, and only fails over on a real transport wedge.

### 4.9 Observer / watchdog (independent in-guest restart authority)

A **second, minimal in-guest process** — separate service/task, separate transport — that
(a) reports the main agent's liveness to a host webhook and (b) pulls a tiny meta-command
set to unwedge it. Because it is its OWN process on its OWN transport, it **survives a
wedge of `rvmc_agent`** and is the in-guest analog of the QMP/libvirt backstop (E) — but
it can do what E cannot: **restart the agent from inside**. **[I]**

- **Transport:** rung F (outbound HTTP poll) — never a listening socket, so the observer
  itself can't be wedged by inbound contention and works on locked-down guests.
- **Supervision, per OS:**
  - Linux: a **second systemd unit** (sibling of `rvmc-agent.service`,
    `guest-agent/rvmc-agent.service`), `Restart=always`, ordered independently so a
    crash-looping main agent doesn't take it down.
  - Windows: a **separate HKLM `…\Run` entry** or a **Scheduled Task** (task runs even
    if the interactive agent's session is stuck) — distinct from the agent's Run key
    (`README.md:20-25`).
  - Mac OS 9: a second faceless MacPython app (or reuse the `:9611` ctl failsafe already
    present, `guest_bridge.py:311`) promoted to the observer role.
- **Minimal command set** (meta only, never artwork tools): `ping`/liveness,
  `restart_agent` (kill + relaunch `rvmc_agent`), `kill_runaway` (terminate a named hung
  child), `switch_channel` (tell the agent to prefer TCP/poll over vioser), `collect_log`.
- **Agreement before acting (anti-flap):** the observer must NOT restart on a single miss.
  Require BOTH signals to agree the agent is dead: (i) the observer's own local probe
  (can it reach `rvmc_agent`'s loopback/pipe?) fails K times, AND (ii) the host webhook —
  which independently ran the §4.2 health poll and confirmed the primary AND fallback are
  both wedged while qemu-ga/QMP show the guest alive — returns a signed `restart` verdict.
  The host owns the decision (it has the cross-channel view); the observer is the actuator.
  Add restart back-off (exponential, capped) and a max-restarts-per-window ceiling so a
  genuinely broken agent doesn't hot-loop. The host records each restart in the audit
  trail (`controller._audit`, used e.g. at `controller.py:649`).

### 4.10 HTTP outbound-poll rung — mechanics

- **Shape:** the in-guest agent (or, if the agent is wedged, the observer) runs a poll
  loop: `GET http://192.168.122.1:8000/agent/<domain>/next?token=<T>` → a pending
  `{req_id, name, arguments}` or 204; execute via the SAME `_call` dispatch; `POST
  …/agent/<domain>/result` with `{req_id, result}`. Reuses the mac9 HTTP client style
  (`urllib`, `guest_bridge.py:308,323-330`) and the existing `tools/call` semantics — no
  new wire vocabulary.
- **Direction:** guest-initiated **outbound only** — so it needs no inbound listener,
  crosses NAT/firewall asymmetry, and is unaffected by a wedged virtio-serial driver
  (W1). This is why it is the **always-available lowest rung**.
- **Limits:** poll interval sets the latency floor (sub-second polling is fine for
  control + unwedge; do **not** stream screenshots over it — that stays on vioser/TCP or
  QMP screendump). Keep payloads small; page large transfers via the existing chunked
  read/write.
- **Auth (mandatory):** per-VM `agent_tcp_token` / `proxy_secret` on every request
  (`config.py:60-62,102`), host-side keyed to the caller's DHCP lease, so a sibling guest
  on `192.168.122.0/24` cannot forge or drain another VM's queue. The host queue route
  binds to the gateway `192.168.122.1:8000` (`config.py:216,65-66`).



- **Workbench-specific (rvmc):** the AI revival loop (`rvmc/agent.py`), wbc/wayback data
  plane, autopsy handoff (`network_config.py`), the whole `guest_*` structured toolset,
  and the assumption of a conservator at the console. The dual-pipeline machinery itself
  (health poller, selector, `TcpHelper`, QMP backstop) lives in `guest_bridge` /
  `controller` / `vmctl_core.backends` and is workbench-neutral.
- **What an exhibition (evmctl) deployment needs:** the SAME control-plane resilience but
  driven by a watchdog, not a human — so the standing heartbeat + auto-failover +
  auto-recovery (§4.2) is arguably MORE important there. Exhibition goldens are long-
  running and unattended: bake the mgmt-NIC + dual-serve into every golden, and wire the
  QMP `reset` backstop (`libvirt_backend.py:80-82`) into the self-heal path so a
  double-dead agent triggers a controlled power-cycle instead of a black screen. The
  mgmt NIC must stay isolated (10.77.0.0/24, no forward) so the control channel is never
  reachable from the exhibition LAN (`catalog.py:84-88`, `libvirt_backend.py:146-151`).
- Portable as-is: `guest_bridge`, `rvmc_wire`, `tcp_helper`, `vmctl_core` backends,
  the domain XML channel emission (`clone.py` / `domain.xml.j2`). Strip the AI loop and
  wbc coupling; keep the transport + failover core.

---

## Executive summary

**Current transport (2 lines):** the host `controller.guest_call` dials, per-instance,
a host-only **virtio-serial** unix socket (vioser lane `.0`, default `AGENT_LANES=1`) and
speaks newline-delimited JSON-RPC 2.0 (`tools/call`) to the in-guest `rvmc_agent`,
connect-per-RPC with a per-lane lock + connect-retry; legacy guests (win2000/98/XP-
pristine/macOS X) use TCP `:9009` fronted by a `TcpHelper`, and Mac OS 9 uses HTTP
`:9610` (+`:9611`).

**Top wedge modes:** (W1) the virtio-win driver wedges when a win10/11 guest exposes >2
vioser ports — the reason the pool is capped at 1 lane; (W3) a hung in-guest handler
occupies the single lane; (W6) a long call starves lane `.0` polls; (W4/W5) agent-not-up
/ stale-socket after restart. All are detected only as **per-call timeouts** — there is
no heartbeat and no automatic fallback today. The agent can also wedge **itself**: reader
threads run handlers inline (`rvmc_agent.py:826-830,648-656`) and `reg_write`/`screenshot`
/AutoIt have no timeout (`:363,370,105-127`) — §4.8 splits reader from a bounded,
per-call-timed worker pool with a heartbeat that bypasses it, so no single call can block
the transport.

**Recommended primary + fallback:** win10/11 & win7/linux → PRIMARY vioser lane `.0`,
FALLBACK **TCP `:9009` over an isolated e1000 mgmt NIC** (the only agent path that
survives the virtio-serial driver wedge, since qemu-ga and a 2nd vioser port both share
that driver); legacy-Windows / macOS X → PRIMARY TCP `:9009`, backstop QMP; Mac OS 9 →
PRIMARY `:9610`, FALLBACK the existing `:9611`. Below the agent fallbacks sits a
**guest-initiated HTTP outbound-poll rung (§4.10)** — an authenticated command queue on
the host gateway `192.168.122.1:8000`, always reachable because it is outbound-only
(survives W1, inbound-blocked and NAT-asymmetric guests) — and an **independent in-guest
observer/watchdog (§4.9)** that reports liveness to a host webhook and can restart or
channel-switch the main agent from its own process. In every class the **ultimate backstop
is host-side QMP/libvirt** (screendump + input-send-event + reset), which needs zero
in-guest cooperation.

**Failover protocol (3-4 sentences):** the in-guest agent already serves vioser AND TCP
concurrently with no session state, so failover is a purely host-side reselection of the
endpoint `_agent_endpoint` returns — no in-guest switch command. A standing health poller
declares the primary wedged after K consecutive short-timeout `system_info` failures
*while* an independence oracle (qemu-ga `guest_ping` / VNC-delta) confirms the guest is
alive, then a per-instance transport mutex quiesces the primary and routes new calls to
the fallback (recovering to primary after K consecutive successes, with hysteresis).
Idempotent reads auto-retry across the switch; mutations either re-issue explicitly
(Option A) or are made safe by a request-id dedup LRU baked into `rvmc_agent` (Option B);
the per-instance mutex plus read-only cross-channel probing prevents split-brain.

**Doc path:** `docs/guest-agent-transport-resilience.md`
