// === per-guest-OS capability → UI registry (research/32) ===
//
// ONE declarative source of truth for "which instance-view feature needs which
// guest-OS capability". The instance frontend (VmDetail / ControlPanel) renders a
// card/control ONLY when the instance's `capabilities` satisfy the feature's
// requirement — driven by this table, NOT by per-component `if os === "..."`
// branches.
//
// WHY: the backend resolves a guest-OS module per instance (vmctl_core.guestos) and
// exposes the subset of the contract it supports as `Instance.capabilities` (a
// string list, gated by the catalog `agent` flag). Mac OS 9 declares almost nothing
// (no agent, no event log, no scriptable proxy/CA), so calling those would 422.
// Windows XP declares the full set. By gating purely on capabilities, the UI
// degrades gracefully per OS with no OS-specific code.
//
// EXTENSIBLE BY DESIGN: adding a new guest OS is a BACKEND change only — write a
// `guestos` module declaring its Capabilities. The frontend adapts automatically:
// every feature already states the capability it needs, so a new OS lights up
// exactly the cards its caps allow. Adding a new *feature* = one entry here +
// gating its render with `featureEnabled(...)`. No edits to unrelated components.

import type { Capability, Instance } from "../model";

// A feature is gated either by a required capability, or "always" (host-side
// features that work regardless of the guest OS — they read the hypervisor/host,
// not the guest). `anyOf` lets a feature accept several caps (OR semantics).
export type FeatureRequirement =
  | { kind: "always" }
  | { kind: "cap"; cap: Capability }
  | { kind: "anyOf"; caps: Capability[] };

export interface FeatureSpec {
  /** Stable key for the instance-view card/control. */
  id: VmFeature;
  /** Short human label (used in dev/debug + the host-OS profile tooltip). */
  label: string;
  /** What the guest OS must support for this feature to render. */
  requires: FeatureRequirement;
}

// The full set of gateable instance-view features. Keep in sync with the cards
// mounted by VmDetail / ControlPanel.
export type VmFeature =
  | "screen" // VNC canvas + send-key (host-side; always)
  | "pointer" // QMP relative-pointer pad (host-side; ALWAYS — essential for a guest
  // with an unusable noVNC mouse, e.g. Mac OS 9. NEVER gate/hide it.)
  | "resolution" // in-guest display-mode change (needs the agent)
  | "chat" // AI chat panel (host-side; always)
  | "snapshots" // qcow2 snapshots (host-side; always)
  | "media" // screenshot / record / audio (host-side; always)
  | "wbc" // Wayback proxy + in-guest CA/proxy apply (needs proxy config)
  | "hardware" // VM hardware edit from domain XML (host-side; always)
  | "network" // network capture monitor (host-side; always)
  | "logs" // logs card (always — host sources always exist; guest tabs self-gate)
  | "agentbox" // in-guest command run / guest-run console (needs the agent)
  | "eventlog" // Windows structured event log (needs read_event_log)
  | "datalink" // host↔guest file share (needs datalink_mount)
  | "plugins"; // per-project plugin registry actions (needs the agent)

// THE REGISTRY. Each entry declares the capability a feature needs. This is the
// only place feature↔capability coupling lives.
export const VM_FEATURES: Record<VmFeature, FeatureSpec> = {
  screen: { id: "screen", label: "VM screen", requires: { kind: "always" } },
  // PointerPad is ALWAYS available: it drives the cursor over QMP (host-side), independent of
  // any guest agent. Mac OS 9's noVNC mouse is broken, so the pad is the only way to click —
  // it must NEVER be hidden for agentless/mac9 guests. Keep `always`.
  pointer: {
    id: "pointer",
    label: "Pointer pad",
    requires: { kind: "always" },
  },
  resolution: {
    id: "resolution",
    label: "Resolution",
    requires: { kind: "cap", cap: "set_resolution" },
  },
  chat: { id: "chat", label: "AI chat", requires: { kind: "always" } },
  snapshots: {
    id: "snapshots",
    label: "Snapshots",
    requires: { kind: "always" },
  },
  media: { id: "media", label: "Media capture", requires: { kind: "always" } },
  wbc: {
    id: "wbc",
    label: "Wayback proxy",
    requires: { kind: "cap", cap: "configure_proxy" },
  },
  hardware: { id: "hardware", label: "Hardware", requires: { kind: "always" } },
  network: {
    id: "network",
    label: "Network monitor",
    requires: { kind: "always" },
  },
  logs: { id: "logs", label: "Logs", requires: { kind: "always" } },
  agentbox: {
    id: "agentbox",
    label: "In-guest agent",
    requires: { kind: "cap", cap: "agent" },
  },
  eventlog: {
    id: "eventlog",
    label: "Event log",
    requires: { kind: "cap", cap: "read_event_log" },
  },
  datalink: {
    id: "datalink",
    label: "Data link",
    requires: { kind: "cap", cap: "datalink_mount" },
  },
  plugins: {
    id: "plugins",
    label: "Plugins",
    requires: { kind: "cap", cap: "agent" },
  },
};

/** Does the instance's declared capability set satisfy this requirement? */
export function meetsRequirement(
  caps: readonly string[],
  req: FeatureRequirement,
): boolean {
  switch (req.kind) {
    case "always":
      return true;
    case "cap":
      return caps.includes(req.cap);
    case "anyOf":
      return req.caps.some((c) => caps.includes(c));
  }
}

/**
 * The single gate used by the instance view: should `feature` render for `inst`?
 *
 * Defensive default: if the backend hasn't sent `capabilities` yet (older API, or
 * the field is absent), we DON'T hide anything — we only gate when we actually know
 * the guest's caps. This keeps the UI from going blank against a stale backend while
 * still hiding unsupported controls once caps are present.
 */
export function featureEnabled(
  inst: Pick<Instance, "capabilities">,
  feature: VmFeature,
): boolean {
  const spec = VM_FEATURES[feature];
  const req = spec.requires;
  if (req.kind === "always") return true;
  const caps = inst.capabilities;
  if (caps == null) return true; // unknown caps → don't hide (graceful against old backend)
  return meetsRequirement(caps, req);
}

// --- host-OS profile line (the recognizable "module" badge) -------------------

const CAP_BLURB: Array<[Capability, string]> = [
  ["agent", "in-guest agent"],
  ["read_event_log", "event log"],
  ["configure_proxy", "proxy/CA"],
  ["set_resolution", "resolution"],
  ["audio_setup", "audio"],
  ["datalink_mount", "data link"],
];

/**
 * A short, human "module" description derived purely from os/guest_os/capabilities
 * — e.g. "Mac OS 9 / Classic — screen + audio; no in-guest agent". Used by the
 * instance-view host-OS badge so each guest reads as a distinct per-OS module.
 */
export function hostOsProfile(
  inst: Pick<Instance, "os" | "guest_os" | "capabilities">,
): {
  name: string;
  os: string | null;
  summary: string;
  supports: string[];
  missing: string[];
} {
  const name = inst.guest_os || inst.os || "Unknown guest OS";
  const caps = inst.capabilities ?? [];
  const supports: string[] = [];
  const missing: string[] = [];
  for (const [cap, blurb] of CAP_BLURB) {
    (caps.includes(cap) ? supports : missing).push(blurb);
  }
  const hasAgent = caps.includes("agent");
  const summary = hasAgent
    ? "full in-guest control"
    : "host-side control only — no in-guest agent";
  return { name, os: inst.os ?? null, summary, supports, missing };
}
