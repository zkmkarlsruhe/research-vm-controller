# rvmctl network proxy stack — evaluation & router design

Analysis + design note. No source was edited producing this document.

Goal (marc): *"understand the different things that flow in and out of each golden
image and how we can proxy this correctly to then hook the router to it. we need
the plugin to be first citizen and the other proxies (could be more than the wbcp)
to follow a ladder."*

Target architecture: a **router** in the traffic path where the **plugin is the
first-class citizen**, and behind it a **ladder of proxies** — the wbc being just
ONE rung, with room for OTHER proxies.

## Repo roots & citation convention

Every claim carries a `file:line` reference. Paths are relative to one of three
repo roots (absolute forms given once here):

- `rvmc/…` &rarr; `<checkout>/research-vm-controller/rvmc/`
- `core/…` &rarr; `<checkout>/vmctl-core/vmctl_core/`
- `wbc/…` &rarr; `<checkout>/wayback-cache-proxy/proxy/wayback_proxy/`

`[VERIFIED]` = read directly in this analysis. `[INFERRED]` = deduced, not proven
by a single line. Anything unmarked is verified.

---

## 0. The gateway/archiving decouple (verified on HEAD `b85f3bf`)

The brief's "we DECOUPLED the gateway from archiving: the wbc gateway now runs
whenever a project needs it (a plugin present OR archiving on); pywb is spun only when
archiving is on" **is implemented in the current code.** Verified:

- `gateway_needed(pid)` = `is_enabled(pid) OR _has_plugin_backends(pid)` — a plugin
  present OR archiving on (`rvmc/wbc.py:895-899`, `_has_plugin_backends` at
  `:891-893`).
- The compose is now assembled from THREE fragments — `_COMPOSE_PROXY` (proxy+redis,
  `rvmc/wbc.py:80-118`), `_SVC_PYWB` (the WARC sidecar, `:120-136`), `_COMPOSE_TAIL`
  (`:140-146`) — and `_render_compose` appends `_SVC_PYWB` ONLY when
  `cfg["enabled"]` (archiving) is true (`rvmc/wbc.py:901-929`, esp. `:919`). So the
  gateway = proxy + redis alone for a plugin-only artwork; pywb is conditional.
- `wbc_enable` → `enable_archiving` (sets `enabled=True`, converges via `up`)
  (`rvmc/controller.py:409-418`; `rvmc/wbc.py:958-963`); `wbc_disable` →
  `disable_archiving`, which KEEPS the gateway up on a plugin-only chain (dropping
  pywb) if a plugin still needs it, else tears it down (`rvmc/controller.py:420-423`;
  `rvmc/wbc.py:965-973`). `ensure_gateway` brings the gateway up on VM-start iff
  `gateway_needed`, with no flag change (`rvmc/wbc.py:975-980`; called from
  `_wbc_autoconfig_instance` at `rvmc/controller.py:695-696`).
- `_render_chain` mirrors this: plugin `type: local` rungs are always emitted (one per
  `backend_host`); the archive rungs (`pywb` iff WARCs → `cache` → `wayback`) are
  emitted ONLY inside `if cfg.get("enabled")` (`rvmc/wbc.py:694-720`, esp. `:708`).

So the lifecycle decouple is real: a plugin-only project gets a gateway (proxy+redis,
plugin-first chain, no pywb) without turning on archiving.

**The architectural point that still stands:** even decoupled, "plugin-first then a
ladder" lives only as YAML list order INSIDE one monolithic HTTP proxy. The decouple
changes container lifecycle and rung selection; it does NOT make the plugin a
first-class citizen above an extensible ladder of independent proxies, and it does not
touch non-HTTP / :443 / DNS / POST. That is the gap the router design in §4 addresses.

---

## 1. Golden-image traffic taxonomy

Everything that crosses the guest NIC, by mechanism, and how it is handled TODAY.

The guest sits on libvirt's stock `default` NAT network (bridge `virbr0`,
`192.168.122.0/24`, gateway `.1`). That network is **not defined in this codebase** —
vmctl-core consumes it and only reads it back (`core/backends/libvirt_backend.py:547-570`,
fallback subnet hardcoded `192.168.122.0/24` at `:570`). [VERIFIED] The only network
XML the repo owns is the isolated, forward-less management net `rvmc-mgmt`
(`10.77.0.0/24`, `deploy/networks/rvmc-mgmt.xml`) used to contain legacy-TCP agents.

### 1.1 Traffic table

| # | Flow (direction) | Mechanism / example | Intercepted today by | Where it leaks / fails |
|---|---|---|---|---|
| A | HTTP GET, proxy-aware (out) | IE/WinINET, Firefox → dead or archived host | wbc forward proxy at `gateway:host_port` (`rvmc/wbc.py:791-795`) → chain | Only if guest OS honors a system proxy AND was pointed at it (§1.3) |
| B | HTTP non-GET (out) | POST to a form/backend | wbc proxy accepts it but `local` rung re-issues a bare **GET** (`wbc/local_client.py:75`); method/body dropped | POST semantics silently lost on every rung; a plugin sees GET |
| C | HTTPS (out) | WinINET/FF → https host | wbc CONNECT is always MITM-terminated with the project CA (`wbc/server.py:540-604`), re-enters same chain | Fails on guests that can't trust the CA or lack the cipher/hash (§1.4); macOS9 cannot install a CA at all |
| D | Raw-socket HTTP :80 (out) | Director net Xtras `getNetText`, Flash `URLLoader`, Java applet, hand-rolled Winsock — own DNS, origin-form `GET / HTTP/1.0` straight to IP:80 (`rvmc/transparent.py:1-14`) | **Opt-in** per-guest DNAT of tcp:80 → stack listener → relays into the wbc proxy (`rvmc/transparent.py:16-43`, `182-247`) | Off by default (`wbc_transparent=False`, `rvmc/config.py:232`); when off these hit the dead live web |
| E | Raw-socket HTTPS :443 (out) | Flash/Director over TLS | **Nothing** — "HTTPS (:443) is out of scope for now" (`rvmc/transparent.py:40-42`) | Total leak/failure for any raw-TLS artwork |
| F | Non-HTTP TCP (out) | RTMP (Flash video), custom binary ports, IRC, game protocols | **Nothing** — no generic TCP handler anywhere (`wbc/server.py:523-527` dispatches HTTP methods only; no raw tunnel) | Rides libvirt NAT to the dead internet; fails |
| G | UDP (out) | game/telemetry, some streaming | **Nothing** — no UDP path | Rides libvirt NAT; fails |
| H | DNS resolution (out) | guest resolves baked hostname before any of the above | **Nothing app-level** — libvirt dnsmasq resolves normally against real DNS; there is no DNS shim except a single dns-host record for `vmctl.local` (`rvmc/config.py:269`) | A baked hostname resolves to a live IP (or NXDOMAIN); raw-socket clients (D/E/F) then dial the wrong place. Only proxy-aware clients (A/C) escape this because the proxy resolves for them |
| I | NTP / time (out) | `w32time` → `time.windows.com` | **Nothing** — clock is guest-local (`localtime` for Windows, `core/catalog.py:77`) | NTP sync silently fails; usually harmless |
| J | Plugin backend contract (out→in) | artwork calls its baked `backend_host` (e.g. a modern JSON/XML API) | wbc chain `type: local` rung → `host.docker.internal:8000/_plugin/<pid>` → plugin `serve_request` (`rvmc/wbc.py:659-720`, `rvmc/api.py:2597-2617`) | Hostname-only claim; GET-only; see §3 |
| K | Guest web store (out→host) | `http://vmctl.local/` inside every guest | dnsmasq dns-host + iptables REDIRECT gateway:80 → high port; per-guest scoped by source IP (`rvmc/config.py:263-274`) | Works; but note it also owns gateway:80, adjacent to the transparent :80 DNAT (§3) |
| L | In-guest agent control (host→in) | rvmc drives the guest via agent | vioser channel or TCP:9009 (`rvmc/config.py:49-62`); mac9 = HTTP JSON-RPC :9610/:9611 (`core/guestos/modules/mac_os_9.py:5-20`) | Control plane, not artwork traffic; contained via `rvmc-mgmt` for legacy-TCP guests |
| M | DNAT'd inbound service to guest | e.g. exposing a server the artwork runs | **Does not exist** — no inbound DNAT/port-forward to guests anywhere; only agent IP-discovery reaches in (`core/backends/libvirt_backend.py:219-253`) | If an artwork is a server expecting inbound connections, nothing routes to it |

### 1.2 The autopsy → rvmc transport contract (the classifier that already exists)

Before revival, autopsy writes `analysis/network-config.json`; rvmc reads it
(`core/network_config.py:1-16`). It already carries the transport decision per work
AND per endpoint — this is the seam a router should consume:

- Work-level `TransportMode = "transparent" | "wininet_proxy" | "mixed"`
  (`core/network_config.py:34-35`).
- Per-endpoint `EndpointTransport = "" | "raw_socket" | "proxy_aware"`
  (`core/network_config.py:36-39`) — a different axis on purpose.
- `Endpoint` carries `url/host/method/trigger/request/expected_response/transport/
  target_date/archive/wildcard_dns` (`core/network_config.py:85-110`).
- `Dns.wildcard` = "wildcard any unresolved name to the gateway"
  (`core/network_config.py:77-82`) — advisory to rvmc, NOT a live dnsmasq rule today.

So the *knowledge* of "this endpoint is raw_socket vs proxy_aware, on port N, method
M" is produced upstream and thrown away at the VM layer — nothing in the live path
consumes `Endpoint.transport` / `Endpoint.method` to decide plumbing. [VERIFIED — no
reader of these fields found in rvmc's proxy-apply path]

### 1.3 Per-OS proxy-honoring capability (who can even be pointed at a proxy)

Resolved via the GuestOS module registry (`core/guestos/registry.py:26-39`). Proxy
config is an **agent-dependent** capability (`core/guestos/capabilities.py:54-66`) —
no agent, no proxy push.

| Guest OS | Module / labels | Proxy mechanism | Notes |
|---|---|---|---|
| WinXP / 2000 / 9x / NT | `WindowsXPModule` (`core/guestos/modules/windows_xp.py:16-24`) | WinINET registry + `netsh winhttp` (`:34`; live impl `rvmc/controller.py:563-620`) | No PAC/WPAD anywhere; explicit reg+netsh only |
| Win7 | `Windows7Module` (`core/guestos/modules/windows_7.py:16`) | WinINET + browser harden (`:26-29`) | |
| Win8/10/11 | `WindowsModernModule` (`core/guestos/modules/windows_modern.py:19-28`) | WinINET + harden (`:38-39`) | |
| Linux | `LinuxModule` (`core/guestos/modules/linux.py:17`) | gsettings + `/etc/profile.d` (`:28-29`; live `rvmc/controller.py:622-643`) | env + GNOME only |
| macOS X 10.6 | `MacOSXModule` (`core/guestos/modules/mac_os_x.py:53-61`) | `networksetup -setwebproxy/-setsecurewebproxy` (`:145-163`) | No browser-store CA, Safari uses system proxy |
| **macOS 9 / Classic** | `MacOS9Module` (`core/guestos/modules/mac_os_9.py:62`) | **NONE** — declares no `configure_proxy`, no `install_ca`, no `cert_profile` (`:74-81`) | Cannot be pointed at a proxy; cannot trust a MITM CA |

- **No PAC/WPAD/autoproxy** is implemented in any module (searched all six). Proxy is
  always an explicit push. [VERIFIED]
- **macOS 9** is the hard case: proxy-aware interception (A) and MITM (C) are both
  impossible. Its ONLY viable interception is transparent DNAT of raw :80 (D) —
  which today relays into the wbc proxy fine, but :443 (E) and non-HTTP (F/G) are
  unreachable.
- **Win2003 coverage gap:** no module label matches `windows-2003`; it falls to the
  `WindowsModernModule` fallback (`core/guestos/registry.py:73`), which would hand a
  2003-era guest a modern SHA-256 / TLS1.2 cert profile
  (`core/guestos/modules/windows_modern.py:48-55`) — likely wrong for MITM. Flag.

### 1.4 Per-OS TLS/hash constraint on the MITM leg (C)

The proxy mints leaves per project from a cert profile (`rvmc/wbc.py:63-68`,
`CertProfile` `core/guestos/contract.py:52-65`). Constraints:

- WinXP RTM/SP1/SP2, Win2000, 2003 RTM → SHA-1 leaves chaining to a SHA-1 root
  (`legacy_nosha2`, TLSv1); pre-SP3 CryptoAPI has no SHA-2 (`rvmc/wbc.py:65`,
  `core/guestos/modules/windows_xp.py:43-53`). The proxy keeps BOTH a SHA-1 and a
  SHA-256 root and CLI-signs SHA-1 because modern `cryptography` refuses it
  (`wbc/https/__init__.py:117-124`, `127-234`). [VERIFIED via wbc agent]
- Cipher floor is `ALL:@SECLEVEL=0` for `legacy`, `DEFAULT` for `modern`
  (`wbc/https/__init__.py:69-72`), TLS min from the profile (`:442-443`).
- Firefox keeps its own NSS trust + HSTS; rvmc disables HSTS and relaxes TLS via
  AutoConfig/user.js (`rvmc/config.py:236-253`).

---

## 2. Current proxy-stack anatomy (end-to-end trace)

### 2.1 How the guest is pointed at the proxy

> **Superseded 2026-10-16.** rvmc no longer writes any proxy setting into a guest (rvmc !164);
> all guest web traffic is captured on the host (§4.3). The text below records the guest-proxy
> era this evaluation was written against.

On `wbc_enable` (or when a VM boots in a wbc-enabled project), for each running
instance the controller calls `_wbc_autoconfig_instance` → `wbc_apply_guest_proxy`
(`rvmc/controller.py:685-696`, `563`; `wbc_apply_guest_proxy` guards on
`gateway_needed` at `:572-575`). Target = `self.wbc.guest_proxy_addr(pid)` =
`<virbr0 gateway>:<host_port>` (`rvmc/wbc.py:791-795`), where
`host_port = 28800 + (numeric_pid % 1000)` (`rvmc/wbc.py:775-789`,
`rvmc/config.py:216-218`). **The "29199" in the brief is a derived per-project port
(pid % 1000 == 399), not a literal** — the actual constant is `wbc_port=8888` inside
the container (`rvmc/config.py:191`), published on the gateway.

Per-OS application (`rvmc/controller.py:578-655`):
- Windows: 3× `reg_write` into `…\Internet Settings` (`ProxyEnable=1`,
  `ProxyServer`, `ProxyOverride`), then `InternetSetOptionW(39/37)` live refresh; plus
  best-effort `netsh winhttp set proxy` for non-WinINET clients.
- Linux: `/etc/profile.d/wbc-proxy.sh` env + `gsettings … proxy mode manual`.
- If `cfg["https"]`, also installs the CA (§2.3).
- If `cfg["transparent"]`, installs the per-guest raw-:80 DNAT (§2.4).

### 2.2 The forward proxy and its chain

Guest → `gateway:host_port` → published into container `wbc-project_<pid>:8888`
(`rvmc/wbc.py:101-102`). The proxy is a hand-rolled asyncio forward proxy
(`wbc/server.py:368-372`), listening `0.0.0.0:8888` (`wbc/config.py:11-12`). It reads
absolute-form (real proxy) or origin-form (transparent) requests
(`wbc/server.py:478-504`, `675-683`).

Chain dispatch lives in the proxy's `BackendChain.fetch` — iterate backends, first
non-None wins, else `[CHAIN] MISS` (`wbc/backend.py:66-73`), entered from
`_process_request` at `wbc/server.py:721`. The chain is built by `build_backend`
from `config.backends.chain` list order (`wbc/backend.py:126-190`, dispatch
`:151-176`). Backend types:

- `local` — `LocalClient`: fnmatch on hostname (`wbc/local_client.py:55-60`; empty =
  catch-all), forwards to `base_url` but **always as GET regardless of the client's
  method** (`wbc/local_client.py:75`), passing `X-Original-Host/URL` (`:77-80`).
- `pywb` — WARC replay via a pywb sidecar (`wbc/pywb_client.py:73-77`).
- `cache` — redis read (`wbc/backend.py:107-120`).
- `wayback` — the only live backend (`wbc/client.py:56-57`, `117`).

The order rvmc renders (`rvmc/wbc.py:694-720`): **plugin `local` rungs FIRST**
(one per `backend_host`), then `pywb` (if WARCs), then `cache`, then `wayback` (if
`live_fallback`). This is exactly "plugin-first then a ladder" — but the ladder is a
YAML list inside one process, and every rung is HTTP-GET-shaped.

### 2.3 MITM CA lifecycle

The proxy generates a persisted root CA (both SHA-1 and SHA-256) on first start under
`/certs` (compose CA volume `rvmc/wbc.py:104-108`; CA-path helpers `:541-556`;
`wbc/https/__init__.py:253-306`). When `cfg["https"]`, `wbc_install_guest_ca`
(call `rvmc/controller.py:646-651`; impl `:709-784`) pulls
the PEM, writes it into the guest, adds it to the Windows ROOT store via in-guest
Python (works on XP with no certutil) and to Firefox enterprise-roots; Linux uses
`update-ca-certificates`. macOS9 has no path here (no `install_ca` capability).

### 2.4 The transparent raw-:80 leg

> **Superseded 2026-10-16.** The per-guest opt-in DNAT is gone; capture is per project and always
> on while the project runs a gateway, for :80 and :443 (§4.3).

For period clients that ignore the proxy (D), an opt-in per-guest `nat PREROUTING
DNAT` keyed to the guest IP redirects tcp:80 to a stack-wide listener on the gateway
(`rvmc/transparent.py:182-247`), plus one `INPUT ACCEPT` because the host INPUT policy
is DROP (`:249-282`). The listener reconstructs the absolute-URI from the `Host:`
header (`rvmc/transparent.py:337-362`), maps source-IP → project (fail-closed), and
relays into that project's wbc forward proxy (`:365-423`, `for_controller` wiring
`:97-110`). It streams proxy→client only, to avoid HTTP/1.0 half-close teardown
(`:403-423`). :443 and non-HTTP are explicitly out of scope (`:40-42`).

### 2.5 The plugin backend route and its auth split

Two routes:
- `/_plugin/{pid}/{path}` (`rvmc/api.py:2597-2617`) — GET+POST, **NO auth by design**;
  serves ONLY `serve_request` (public backend bytes), never `serve_web`/operator
  state. This is where the chain's `local` rung points via
  `host.docker.internal:8000/_plugin/<pid>` (`rvmc/config.py:195`, `rvmc/wbc.py:94-97`).
- `/plugins/{path}` (`rvmc/api.py:2620-2669`) — three-way origin gate: trusted operator
  (`auth._proxy_ok`, `X-RVMC-Proxy == proxy_secret`), guest origin (source IP ∈
  `guest_network_cidrs`, `rvmc/api.py:2577-2594`, `rvmc/config.py:110`), else 401.

Plugin dispatch is `serve_request` over a handler chain, first non-None wins
(`core/plugins/runtime.py:186-200`). A plugin claims traffic ONLY by manifest
`backend_host` (a single hostname, `core/plugins/spec.py:36-40`) — no port, protocol,
path, or method claim exists in the manifest. Path/verb ownership is decided at
dispatch time by the handler inspecting `PluginRequest` and returning None to pass
through (`core/plugins/runtime.py:29-43`).

### 2.6 Isolation & lifecycle

Per-project network isolation: wbc + redis (+ pywb when archiving) join only
`proj_<pid>` (`rvmc/wbc.py:93,115,132`; tail `:143-145`; net name from
`spawner.project_net`), so project A cannot reach project B's proxy/redis (isolation
note `rvmc/wbc.py:138-142`). redis is a hard
dependency of the proxy (`wbc/cache.py:68-72`, ping on boot). Config is live-reloaded
via redis pub/sub `wayback:config_reload` (`rvmc/wbc.py:823-836`, `wbc/server.py:404-476`).

**Confirmation of the brief's claim:** yes, the wbc chain ALREADY implements
"plugin-first then ladder" — but *inside* one proxy, as YAML order, and only for
HTTP-GET-shaped traffic. It is a chain of backend *handlers*, not a router in front
of independent *proxies*.

---

## 3. Correctness gaps & risks

Where "one HTTP(S) proxy for everything" breaks:

1. **Non-HTTP never touches the proxy (F/G/E).** The proxy only speaks HTTP; CONNECT
   is always MITM'd or 501'd, never tunneled (`wbc/server.py:523-527`, `550-551`).
   Raw TLS :443 from Flash/Director (E) and any RTMP/custom-TCP/UDP (F/G) ride libvirt
   NAT to the dead internet. For a 2001 Flash-video or Director-streaming piece this
   is a silent total failure. **Highest-impact gap.**

2. **`local` (and the whole chain) is GET-only; POST bodies are dropped (B/J).** A
   plugin backend that must answer a POST (form submit, RPC) receives a bare GET with
   no body (`wbc/local_client.py:75`). An artwork's `xml.php?m=&q=` GET-style API works;
   a POST API does not. This directly caps what "plugin as first-class citizen" can do
   over the proxy path — even though the `/_plugin` route itself accepts POST
   (`rvmc/api.py:2597`), the proxy never forwards the method/body to reach it.

3. **DNS is not intercepted (H).** Proxy-aware clients (A/C) are fine because the
   proxy resolves for them. But raw-socket clients (D/E/F) do their OWN DNS and dial
   the resolved live IP. Today only :80 (D, opt-in) is caught by DNAT *after* DNS; a
   baked hostname that resolves to NXDOMAIN or a squatted IP breaks before the DNAT.
   Contrast the "btn" style fix where a baked IP is patched into the `.swf` — that is
   a per-artwork workaround, not a systemic DNS shim. `Dns.wildcard`/`seed_hosts`
   exist in the contract (`core/network_config.py:77-82`) but nothing applies them to
   dnsmasq. [VERIFIED — no dnsmasq-writer consuming `Dns` found]

4. **Hostname `local`-match is fnmatch, order-sensitive, greedy (J).** An empty
   `hostnames` list is a catch-all (`wbc/local_client.py:57-58`); rvmc never renders
   empty, but a plugin declaring `*` as `backend_host` would swallow the entire chain
   ahead of pywb/cache/wayback. There is no conflict detection across plugins — two
   plugins claiming overlapping hosts resolve by manifest-directory sort order
   (`rvmc/wbc.py:676-692`). [INFERRED impact; matching logic VERIFIED]

5. **Both-at-once works, but only within the HTTP-GET envelope.** A project needing a
   plugin AND real archived web AND live web simultaneously is handled: the rendered
   chain is `local(plugin) → pywb → cache → wayback` (`rvmc/wbc.py:694-720`) and
   first-match wins. This composition is correct *for proxy-aware GET HTTP/HTTPS*. It
   is NOT available to raw-socket, non-HTTP, or POST traffic.

6. **Rung failure modes are silent-fallthrough.** A backend returning None passes to
   the next rung (`wbc/backend.py:66-73`); a dead pywb sidecar or a crashed plugin
   handler is not distinguished from "no snapshot" — the request quietly falls through
   to cache/wayback (or to live web, or to a chain MISS). A plugin handler that
   *raises* is surfaced (`core/plugins/runtime.py:192-199`), but a plugin backend that
   is simply unreachable over `host.docker.internal` returns nothing and the artwork
   silently gets archived/live content instead of its intended modern backend.

7. **gateway:80 is double-claimed.** The guest web store REDIRECTs gateway:80 → its
   high port (`rvmc/config.py:271-274`) while the transparent leg DNATs guest tcp:80 →
   the intercept listener (`rvmc/transparent.py:211-247`). These are different chains
   (nat OUTPUT/REDIRECT vs nat PREROUTING DNAT scoped by `-s guest_ip`) so they
   coexist, but it is a fragile adjacency worth a regression test. [INFERRED — both
   rules verified; no live collision proven]

8. **macOS9 has no proxy or MITM path at all (§1.3).** For a classic-Mac artwork the
   ONLY lever is the transparent :80 DNAT; https and non-HTTP are unreachable.

---

## 4. The router design (the core ask)

### 4.1 Is the wbc chain the right place for the router?

No — not as-is. The current `backends.chain` is a chain of **content handlers inside
one HTTP proxy**, not a router in front of **independent proxies**. It conflates three
concerns that the goal wants separated:

- **Admission / transport** (is this HTTP? HTTPS? raw TCP? which port? which guest?).
- **Claim / routing** (who wants this — the plugin? an archive? live web?).
- **Backend mechanics** (WARC replay, redis, wayback, a plugin call).

Because the chain lives *behind* the "is it HTTP GET" gate, it can never route
non-HTTP or non-GET traffic, and it can never place a rung that is itself a *different
proxy* speaking a different protocol. The plugin is "first" only in YAML order; it is
not a first-class citizen that gets first refusal on ALL guest egress.

The router the goal describes must sit **above** the HTTP-proxy assumption.

### 4.2 Router responsibility & interface

A first-class router R receives ALL guest egress (HTTP, HTTPS, raw TCP, and ideally a
DNS view), and for each flow:

1. Identifies the guest → project (source IP, the mapping already used by the
   transparent leg and web store, `rvmc/transparent.py:97-110`).
2. Builds a normalized `Flow` — `{proto, dst_host, dst_port, method, path, guest_ip,
   pid, tls?}` — enriched from the autopsy `Endpoint` contract where present
   (`core/network_config.py:85-110`), which already classifies raw_socket vs
   proxy_aware per endpoint.
3. Offers the flow to the **plugin first** (first refusal). If a plugin claims it
   (by host, and — new — optionally by port/proto/path), R hands the flow to the
   plugin backend and stops.
4. Otherwise walks a **registered ladder of proxy rungs** until one answers: wbc
   (archive/cache/live), pywb, a future DNS-shim, a raw-TCP-shim, live-egress, etc.
5. Applies policy (live-web allow/deny, throttle) as a rung, not a hardcode.

A rung is a small interface: `can_handle(flow) -> bool` and `handle(flow) -> response
| None` (None = decline, fall through — the same first-non-None semantics the chain
and plugin registry already use, `wbc/backend.py:66-73`, `core/plugins/runtime.py:186-200`).
This makes "more than the wbcp" a registration, not a rewrite.

### 4.3 How each golden image hooks into R — as built (host DNAT)

The first version of this section proposed three doors: a guest proxy setting for proxy-aware
guests, a transparent DNAT for raw-socket guests, and a DNS writer. The guest proxy door was the
source of a whole failure class (dead proxies left in guests and baked into goldens, Firefox
`lockPref` not reset, Mac OS X without proxy or CA, raw-socket apps ignoring it anyway). It was
dropped. As built (2026-10-16), **every** guest of a gateway project is captured on the host;
the guest gets no proxy setting.

Prerequisite (vmctl-core !35): the project net's DHCP hands out the gateway as default route
(`dhcp-option=3,10.177.<idx>.1`, overriding libvirt's empty option for isolated nets;
`redefine()` for existing nets). Off-subnet destinations land on the gateway; DNAT to a local
address goes to INPUT, so the live web stays blocked (FORWARD REJECT).

Per-project iptables rules, tag `rvmc-wbc-transparent:p:<pid>`, inserted before DOCKER
(`rvmc/transparent.py`):

| door | match on `-i rvmc-p<idx>0` | target | listener |
|---|---|---|---|
| :80 | tcp dport 80, `! -d 10.177.<idx>.0/24` | DNAT `<gw>:28700` | rebuilds the absolute URI from `Host:`, relays into the project's wbc (or the router when `router_primary`) |
| DNS | udp dport 53 `-d <gw>` (no subnet exception) | REDIRECT `:28700` | answers every A query with a stable IP from the synthetic pool; `vmctl.local`, the host name and the gateway literal stay on the gateway |
| :443 | tcp dport 443 `-d 198.18.0.0/15` | DNAT `<gw>:28701` | TLS door, see below |

- **Synthetic pool** `198.18.0.0/15` (RFC 2544, never a real host): one stable IP per name,
  stack-wide, persisted in `state/synthetic_dns.json`. The project comes from the ingress bridge
  and source subnet, not from the IP. The pool is what keeps the hostname for :443 when the
  client sends no SNI (XP/2000 Schannel, IE6/IE8).
- **TLS door** (:28701): `SO_ORIGINAL_DST` -> pool name; reads the ClientHello and parses SNI
  (SNI wins on a mismatch, logged); no name -> close + audit (fail-closed). Then
  `CONNECT <name>:443` to the project's wbc, waits for `200`, replays the ClientHello and splices
  both directions. wbc MITMs with a leaf from the project CA.
- **Cert profile per guest:** the door adds `X-WBC-Cert-Profile: <profile>` to the CONNECT
  (source IP -> instance -> `_wbc_cert_profile`), so one project mixes SHA-1 leaves for XP and
  SHA-256 for Win10 (rvmc !163). wbc honours the header only from the trusted gateway peer
  (wayback-cache-proxy !56); the :80 relay strips any copy a guest sends.
- **Lifecycle:** rules exist exactly while `wbc.gateway_needed(pid)` holds **and** the stack is
  running (rvmc !160): set in `_wbc_prepare`, removed after `wbc.down()` and on project delete,
  re-applied idempotently (`-C`) for every gateway project at rvmc start. No guest agent and no
  guest write is involved. `br_netfilter` is not loaded, so guest-to-guest traffic on the bridge
  never passes these rules; the subnet exception covers it anyway.
- **What stays in the guest** (rvmc !162, !164, !169): only what the MITM needs — the project CA
  (Windows `LOCAL_MACHINE\ROOT` via `CERT_STORE_PROV_SYSTEM_W`; Linux both roots; Mac OS X via
  vmctl-core `install_ca`, Tiger `certtool`, 10.6 `security` through `sudo -n`), Firefox
  `enterprise_roots` plus a direct CA import, HSTS/TLS relaxation and `SecureProtocols` with
  TLS 1.0 for IE. Installed after start once the agent answers, also for plugin-only projects.
- **Web store:** shares gateway :80; a request with `Host: vmctl.local` is handed to the store,
  whose :80 REDIRECT is scoped to the project's own gateway (rvmc !165, !167).

Not covered (known limits):
- q800 guests (SLiRP, not on the project bridge).
- Ports other than 80/443; non-HTTP protocols.
- :443 to an IP literal (no pool name, not captured).
- HTTPS for plugin shims via the router: `router_gateway` answers `CONNECT` with 501 (P2b);
  the TLS door always goes to wbc.
- Mac OS X 10.6: the CA install needs a sudoers line in the golden (agent runs as `vmctl`).

MRs: wayback-cache-proxy !54 (CI), !55 (MITM on main + ClientHello race fix), !56 (per-CONNECT
cert profile hint, reload fix); vmctl-core !35 (DHCP default route), !36 (Tiger CA), !37 (10.6 CA
via `sudo -n`); rvmc !157, !159 (project :80 + DNS door), !160, !161 (:443 door + pool), !162,
!163, !164 (no guest proxy), !158 (wbc image pinned on Harbor), !165, !167, !168 (docker without
sudo), !169, !170 (running proxies recreated on the current image pin); vmctl-deploy !10
(autodeploy brings the vmctl-core pin along with rvmc).

### 4.4 How a plugin declares what it claims

Today: `backend_host` (one hostname) only (`core/plugins/spec.py:36-40`). For a
first-class router this is insufficient — a plugin cannot claim a raw-TCP port, a TLS
host, or restrict to a path/method. Proposed manifest extension (additive; pydantic
`extra` already tolerant):

```yaml
claims:
  - host: "api.artwork.example"     # fnmatch, as today
    ports: [80, 443]                # default [80,443]; add e.g. 1935 for RTMP
    protocols: [http, https]        # http|https|tcp|udp
    methods: [GET, POST]            # empty = any; enables POST plugins (gap B)
    paths: ["/api/*"]               # optional narrowing
```

Keep `backend_host` as the shorthand that expands to a single default HTTP(S) claim,
so existing plugins are unchanged. A plugin still *serves* via the same
`serve_request` handler-chain (`core/plugins/runtime.py:186-200`); the manifest claim
is only the router's admission hint (and lets R detect claim conflicts at bind time
instead of silently ordering by directory sort — gap 4).

### 4.5 Where R lives — three options

**Option 1 — Generalize wbc into "the router" (least change).**
Extend the wbc proxy: add a raw-TCP/:443 front door, make the chain rung-typed with
`can_handle`, let the `local` rung forward method+body. Plugin stays a `local` rung.
- Pro: one container, reuses CA/throttle/redis/reload; smallest diff.
- Con: entrenches the HTTP-proxy-first shape; non-HTTP and DNS bolted onto a proxy
  that was designed around HTTP GET; the plugin is still "a rung," not above the
  ladder; wbc becomes a god-object instead of "just one rung."
- Verdict: rejects the goal ("wbc should be just ONE rung").

**Option 2 — Router as a thin front process in rvmc, ladder of backends behind it
(recommended).**
A new `Router` in the rvmc process (peer to `TransparentIntercept`,
`rvmc/transparent.py`) owns all three doors (proxy/transparent/DNS) and a registry of
rungs. Rung 0 is the plugin (calls `serve_request` directly, in-process — no
`host.docker.internal` hop for rvmc-hosted plugins). Rung 1..N are proxies: wbc
(unchanged, now demoted to one HTTP rung reached over the network), pywb, live-egress,
future shims. The guest's proxy setting and DNATs point at R, not at wbc.
- Pro: plugin is genuinely first-class and above the ladder; wbc becomes one
  swappable rung; new rungs are registrations; reuses the existing source-IP→project
  and DNAT machinery; portable — the `Router`/rung interface is OS-neutral and can be
  lifted into evmctl. Non-HTTP/:443/DNS doors are first-class, not bolted onto an HTTP
  proxy.
- Con: R must implement the raw-TCP/TLS front doors (real work); an in-process router
  in rvmc shares its failure domain (mitigated: keep it a separately-supervised
  thread like `TransparentIntercept` already is, `rvmc/transparent.py:113-146`).
- Verdict: matches the goal most directly with the least conceptual violence.

**Option 3 — Dedicated router container per project.**
R as its own container on `proj_<pid>`, wbc/pywb/redis behind it.
- Pro: cleanest isolation; router can scale/restart independently; closest to a
  production topology.
- Con: another container per project (already 3); the plugin lives in the rvmc
  process, so a container router still needs `host.docker.internal` to reach it,
  reintroducing the exact hop Option 2 removes for rvmc-hosted plugins; more moving
  parts for a research workbench.
- Verdict: right long-term shape for evmctl (§5), heavier than rvmctl needs now.

### 4.6 Recommendation

Adopt **Option 2** for rvmctl. Concretely:

1. Extract a `Router` (rvmc, thread-supervised like `TransparentIntercept`) with a
   `Rung` protocol (`can_handle(flow)`, `handle(flow) -> resp|None`) and the
   first-non-None ladder semantics already used two places in the codebase.
2. Rung 0 = plugin (first refusal), driven by the extended manifest `claims` (§4.4);
   in-process `serve_request` for rvmc-hosted plugins, HTTP `/_plugin/<pid>` for
   containerized ones — and forward method+body so POST plugins work (fixes gap B/2).
3. Rung N = wbc, demoted to one HTTP(S) archive rung (chain inside it simplified to
   pywb→cache→wayback; the plugin `local` rung moves UP into R).
4. Doors into R: host DNAT only, no guest proxy setting (built, §4.3): :80, the DNS door
   with the synthetic pool, and the :443 TLS door (fixes gaps D/E/H/3). Still open: a generic
   TCP door for raw/non-HTTP ports (gaps F/1).
5. Consume the autopsy `network-config.json` `Endpoint.transport`/`method`/`ports`
   fields (`core/network_config.py:85-110`) to pre-seed which door + which rung each
   baked endpoint needs — the classification already exists upstream and is currently
   discarded.
6. Detect plugin claim conflicts at bind time (fixes gap 4).

This makes the plugin the first-class citizen, turns wbc into one rung of an
extensible ladder, and closes the non-HTTP/:443/DNS/POST leaks that the single-proxy
model structurally cannot.

---

## 5. rvmctl → evmctl portability (terse)

- **Portable as-is:** the `Router`/`Rung` interface, the plugin claim model
  (`core/plugins/spec.py`), the GuestOS `configure_proxy` seam (`core/guestos/contract.py:113`),
  the source-IP→project mapping, and the autopsy transport contract
  (`core/network_config.py`) — all OS-neutral and already shared code.
- **rvmctl-specific, must change for evmctl:**
  - `host.docker.internal:8000/_plugin` (`rvmc/config.py:195`) — assumes rvmc-on-host +
    docker-desktop host-gateway; production needs an explicit stack address or an
    in-process plugin host. Option 2's in-process rung 0 sidesteps this.
  - Per-project `proj_<pid>` containers and deterministic host-port publishing
    (`rvmc/wbc.py:775-789`) — a single-artwork exhibition box wants one router, not a
    per-project fan-out; collapse to one R with static ports.
  - Passwordless-sudo iptables from a workbench process (`rvmc/transparent.py:211-282`)
    — exhibition runtime should install DNAT/REDIRECT via a supervised, least-priv
    helper, not ad-hoc sudo.
  - Live redis config-reload and the admin crawler (`rvmc/wbc.py:823-836`) are
    research conveniences; exhibition can render config once and omit the crawler.
- **Recommended split:** ship the `Router` + `Rung` + claim model in vmctl-core (both
  controllers import it); keep the doors' *installation* (DNAT/proxy-push/dnsmasq) in
  each controller's environment adapter. For evmctl, Option 3's dedicated-container
  router becomes attractive (isolation, independent restart); the interface is
  identical, only the hosting changes.
</content>
</invoke>
