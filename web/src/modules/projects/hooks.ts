import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { get, post } from "../../lib/api";
import type { ProjectDetail } from "../model";

export const useProject = (pid: string) =>
  useQuery({
    queryKey: ["project", pid],
    queryFn: () => get<ProjectDetail>(`/api/v1/projects/${pid}`),
    enabled: !!pid,
  });

// --- 3-tier RBAC: project membership + delegated onboarding ----------------
export interface ProjectMember {
  username: string;
  email: string;
  name: string;
  admin: boolean;
}
export interface ProjectMembers {
  members: ProjectMember[];
  admins: ProjectMember[];
  error?: string;
}

export const useProjectMembers = (pid: string) =>
  useQuery({
    queryKey: ["project-members", pid],
    queryFn: () => get<ProjectMembers>(`/api/v1/projects/${pid}/members`),
    enabled: !!pid,
  });

// Per-project wayback-cache-proxy state (enableable feature, research/24 §5.2).
export interface WbcStatus {
  enabled: boolean;
  running: boolean;
  route: boolean;
  path: string;
  proxy: string; // guest-reachable host:port (virbr0 gateway:hostport) for the browser proxy
  stack_proxy?: string; // compose-DNS address (controller-side only; not guest-usable)
  auto_proxy?: boolean; // auto-config the guest browser proxy on VM start
  https?: boolean; // MITM https with the trusted root CA
  ca_present?: boolean; // the MITM root CA has been generated (stack brought up)
  target_date?: string;
  speed?: WbcSpeed;
  access_mode?: "open" | "allowlist";
  warc_count?: number;
  detail?: string;
}

// THE single source of truth for every wbc toggle (the top control in the VM view
// / popped-out ControlPanel AND the switch in the settings tab). All of them read
// this one ["wbc", pid] query and every enable/disable invalidates it, so flipping
// one is reflected in the others. Two extra behaviours keep them in sync when they
// live in *different* windows (the pop-out has its own QueryClient, so plain
// invalidation can't reach it) or while the backend stack is mid-transition:
//   - refetchOnWindowFocus: focusing a window re-reads the true backend state, so a
//     flip made in the pop-out shows up in the main window on focus and vice-versa.
//   - refetchInterval while enabled-but-not-yet-running: the "starting…" badge
//     resolves to "running" on its own once the docker stack is up, no manual reload.
export const useWbcStatus = (pid: string) =>
  useQuery({
    queryKey: ["wbc", pid],
    queryFn: () => get<WbcStatus>(`/api/v1/projects/${pid}/wbc/status`),
    enabled: !!pid,
    refetchOnWindowFocus: true,
    refetchInterval: (q) => {
      const s = q.state.data;
      // poll while the stack is coming up/going down (enabled flag and the actual
      // container state disagree); otherwise leave it alone.
      return s && s.enabled !== s.running ? 2500 : false;
    },
  });

// Shared enable/disable mutation so the top toggle and the settings-tab switch run
// the IDENTICAL request + invalidation — no divergent local copies of the logic.
// Invalidates the status query (all toggles) and the per-project config (the tab's
// snapshot/speed form reflects the new running stack).
export const useWbcToggle = (pid: string, onError?: (e: unknown) => void) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (on: boolean) =>
      post(`/api/v1/projects/${pid}/wbc/${on ? "enable" : "disable"}`, {}),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["wbc", pid] });
      qc.invalidateQueries({ queryKey: ["wbc-config", pid] });
    },
    onError,
  });
};

// --- wbc admin (research/24 §5.2): config, WARC store, pre-spider ----------
export const WBC_SPEEDS = [
  "none",
  "14.4k",
  "28.8k",
  "56k",
  "isdn",
  "dsl",
] as const;
export type WbcSpeed = (typeof WBC_SPEEDS)[number];

export interface WbcWarc {
  id: string;
  name: string;
  size: number;
  captured_date: string; // YYYYMMDD or ""
  order: number;
  uploaded_at: string;
  by: string;
  source: string; // upload | spider
}

export interface WbcConfig {
  enabled: boolean;
  target_date: string; // YYYYMMDD
  speed: WbcSpeed;
  speed_user_override: boolean;
  access_mode: "open" | "allowlist";
  live_fallback: boolean;
  auto_proxy: boolean; // auto-config the guest browser proxy when a VM starts
  https: boolean; // MITM https with the trusted root CA
  warcs: WbcWarc[];
}

export interface WbcSpiderStatus {
  state: string; // idle | running | stopping | pending_start | unknown
  progress: {
    fetched?: number;
    total?: number;
    errors?: number;
    current_url?: string;
  };
  seeds: { url: string; depth: number }[];
  log: string[];
  detail?: string;
}

export const useWbcConfig = (pid: string) =>
  useQuery({
    queryKey: ["wbc-config", pid],
    queryFn: () => get<WbcConfig>(`/api/v1/projects/${pid}/wbc/config`),
    enabled: !!pid,
  });

export const useWbcWarcs = (pid: string) =>
  useQuery({
    queryKey: ["wbc-warcs", pid],
    queryFn: () => get<WbcWarc[]>(`/api/v1/projects/${pid}/wbc/warcs`),
    enabled: !!pid,
  });

export const useWbcSpiderStatus = (pid: string, enabled: boolean) =>
  useQuery({
    queryKey: ["wbc-spider", pid],
    queryFn: () =>
      get<WbcSpiderStatus>(`/api/v1/projects/${pid}/wbc/spider/status`),
    enabled: !!pid && enabled,
    refetchInterval: (q) => (q.state.data?.state === "running" ? 2000 : false),
  });

// --- stack-wide wbc auto-enable + inherited defaults (admin) ---------------
// "auto_enable" gives every NEW project its OWN wbc instance, enabled by default,
// inheriting these defaults (which the per-project tab can still override). NOT a
// single shared proxy — that would lose per-project WARC scoping.
export interface WbcGlobal {
  auto_enable: boolean;
  target_date: string; // YYYYMMDD
  speed: WbcSpeed;
  speed_user_override: boolean;
  access_mode: "open" | "allowlist";
  live_fallback: boolean;
  auto_proxy: boolean; // stack-wide default for auto-configuring the guest proxy
  https: boolean; // stack-wide default for MITM https with the trusted CA
}

export interface WbcBackfillResult {
  pid: string;
  ok: boolean;
  log?: string;
  error?: string;
}

export const useWbcGlobal = (enabled: boolean) =>
  useQuery({
    queryKey: ["wbc-global"],
    queryFn: () => get<WbcGlobal>("/api/v1/admin/wbc/defaults"),
    enabled,
  });

// --- per-project conservation plugins: author + bind ----------------------
// The plugin authored in the project's code-server workspace, bound (loaded +
// served) into the controller. Files list + bound list + state, with a Bind button.
export interface PluginInfo {
  id: string;
  name: string;
  version?: string;
}

export interface PluginFile {
  path: string;
  size: number;
}

export interface PluginBindResult {
  ok: boolean;
  project: string;
  dir?: string;
  loaded: PluginInfo[];
  errors: string[];
}

export const usePluginFiles = (pid: string) =>
  useQuery({
    queryKey: ["plugin-files", pid],
    queryFn: () => get<PluginFile[]>(`/api/v1/projects/${pid}/plugins/files`),
    enabled: !!pid,
  });

export const useBoundPlugins = (pid: string) =>
  useQuery({
    queryKey: ["plugins-bound", pid],
    queryFn: () => get<PluginInfo[]>(`/api/v1/projects/${pid}/plugins`),
    enabled: !!pid,
  });

export const useProjectPluginState = (pid: string) =>
  useQuery({
    queryKey: ["plugins-state", pid],
    queryFn: () =>
      get<Record<string, unknown>>(`/api/v1/projects/${pid}/plugins/state`),
    enabled: !!pid,
  });
