import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { isAxiosError } from "axios";
import { notifications } from "@mantine/notifications";

import { del, get, patch, post } from "../../lib/api";
import type { ToolCard } from "../model";

// --- the artwork drive (research/68): one project == one artwork ------------
// Mirrors vmctl_core.drive.DriveManifest — the lifecycle's source of truth.

export const STAGES = [
  "intake",
  "analysis",
  "workbench",
  "exhibition",
] as const;
export type Stage = (typeof STAGES)[number];

export interface ArtworkMeta {
  id: string;
  title: string;
  artist: string;
  received: string; // ISO date the bundle arrived
  provenance: Record<string, unknown>; // source, license, note, …
}

export interface AnalysisRef {
  job_id: string;
  status: string; // queued | running | done | failed | ""
  base_suggestion: string; // catalog base_id, pre-fills "start VM"
}

export interface HelperRef {
  id: string;
  source: string;
  sha256: string;
}

export interface InstanceRecipe {
  base_id: string;
  hw: Record<string, unknown>;
  ready_snapshot: string;
}

export interface DriveManifest {
  drive_format?: number;
  artwork: ArtworkMeta;
  stage: Stage | string;
  analysis: AnalysisRef;
  helpers: HelperRef[];
  workbench: { plugin_id: string; instances: InstanceRecipe[] };
  exhibition: { bundles: string[] };
}

// GET /drive 404s for pre-drive projects — surface that as `null`, not an error,
// so the lifecycle UI can degrade gracefully (hide the bar, skip the flow).
export const useDrive = (pid: string) =>
  useQuery({
    queryKey: ["drive", pid],
    queryFn: async (): Promise<DriveManifest | null> => {
      try {
        return await get<DriveManifest>(`/api/v1/projects/${pid}/drive`);
      } catch (e) {
        if (isAxiosError(e) && e.response?.status === 404) return null;
        throw e;
      }
    },
    enabled: !!pid,
    // the start flow's step states are DERIVED from this (multi-user, resumable):
    // re-read on focus so another conservator's progress shows up.
    refetchOnWindowFocus: true,
  });

export interface DriveIdentityPatch {
  title?: string;
  artist?: string;
  received?: string;
  provenance?: Record<string, unknown>;
}

export const useDrivePatch = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: DriveIdentityPatch) =>
      patch<DriveManifest>(`/api/v1/projects/${pid}/drive`, body),
    onSuccess: (m) => {
      qc.setQueryData(["drive", pid], m);
      notifications.show({ color: "green", message: "Artwork identity saved" });
    },
    onError: notifyErr,
  });
};

// --- the original bundle: <drive>/artwork/, immutable -----------------------
export interface ArtworkFile {
  name: string;
  size: number;
  modified_at: string;
}

export const useArtworkFiles = (pid: string) =>
  useQuery({
    queryKey: ["artwork", pid],
    queryFn: () =>
      get<{ files: ArtworkFile[] }>(`/api/v1/projects/${pid}/artwork`).then(
        (r) => r.files,
      ),
    enabled: !!pid,
    refetchOnWindowFocus: true,
  });

// --- stage 1: analysis (artwork-autopsy on the drive) ------------------------
// STEP 1.5 preflight report (domain/preflight.py) — the "is this only the artwork?" question,
// surfaced when autopsy pauses at awaiting-confirmation (a possible bundled runtime installer).
export interface PreflightInfo {
  message?: string;
  installers?: Record<string, string>; // dest → installer kind (e.g. "installer:nsis")
  installer_members?: number;
  total_members?: number;
  needs_confirmation?: boolean;
}

export interface AnalysisStatus {
  status: string; // none | queued | running | awaiting-confirmation | done | done-partial | failed
  job_id?: string;
  report_ready?: boolean;
  pdf_ready?: boolean;
  pdf_pending?: boolean; // record written, PDFs still being rendered by autopsy
  base_suggestion?: string;
  catalog_matches?: string[]; // catalog base ids matching autopsy's OS pick
  catalog_note?: string; // set when no catalog base runs the pick
  awaiting_confirmation?: boolean;
  preflight?: PreflightInfo | null;
  remote?: Record<string, unknown>;
}

const ANALYSIS_ACTIVE = new Set(["queued", "running", "started", "pending"]);
export const analysisRunning = (s?: AnalysisStatus) =>
  !!s && !s.report_ready && ANALYSIS_ACTIVE.has(s.status);
// Paused at STEP 1.5, holding for the researcher's confirm/cancel.
export const analysisAwaiting = (s?: AnalysisStatus) =>
  !!s && s.status === "awaiting-confirmation";

export const useAnalysisStatus = (pid: string) =>
  useQuery({
    queryKey: ["analysis-status", pid],
    queryFn: () =>
      get<AnalysisStatus>(`/api/v1/projects/${pid}/analysis/status`),
    enabled: !!pid,
    refetchOnWindowFocus: true,
    // poll every 3s while the autopsy job is queued/running OR paused for confirmation (another
    // conservator may answer it) — stop once a report is ready or it goes terminal.
    refetchInterval: (q) =>
      analysisRunning(q.state.data) || analysisAwaiting(q.state.data)
        ? 3000
        : q.state.data?.pdf_pending
          ? 10000
          : false,
  });

// autopsy's manifest.json (IntakeReport) — only the fields the UI renders; the
// full object is model-driven and open-ended, so keep extras as unknown.
export interface AnalysisEntryPoint {
  path: string;
  kind: string;
  evidence?: string;
}
export interface AnalysisManifest {
  job_id?: string;
  verdict?: string;
  work_kind?: string;
  confidence?: string;
  entry_point?: AnalysisEntryPoint | null;
  // set by `autopsy rerender`: deterministic parts rebuilt, narrative from the original run
  rerender?: {
    at: string;
    code_version: string;
    backup?: string | null;
  } | null;
  structure?: {
    tree_summary?: string;
    formats?: { format: string; count: number; puid?: string | null }[];
  };
  layers?: {
    host?: {
      base_os?: string | null;
      arch?: string | null;
      resolution?: string | null;
      display?: string | null;
    };
    guest?: { runtime?: string[]; entry_point?: string | null };
    network?: {
      endpoints?: { url: string; status: string; handling: string }[];
      protocols?: string[];
    };
  };
  [k: string]: unknown;
}

export interface RunbookStep {
  layer: string;
  text: string;
  note?: string | null;
}
export interface RunbookFlag {
  layer: string;
  text: string;
  requires_execution?: boolean;
  patch_art?: boolean;
  rationale?: string | null;
}
export interface RunbookVerify {
  layer: string;
  text: string;
  fidelity?: boolean;
}
export interface AnalysisRunbook {
  title?: string;
  steps?: RunbookStep[];
  verify?: RunbookVerify[];
  flags?: RunbookFlag[];
}

export interface AnalysisSuggestions {
  suggested_base_vm?: {
    pick: string;
    alternatives?: string[];
    rationale?: string;
  };
  suggested_tools?: { tool_id: string; why?: string; match?: string }[];
}

export interface AnalysisReport {
  manifest: AnalysisManifest;
  runbook: AnalysisRunbook;
  suggestions: AnalysisSuggestions;
  kb_docs: string[];
  catalog_matches?: string[];
  catalog_note?: string;
}

export const useAnalysisReport = (pid: string, ready: boolean) =>
  useQuery({
    queryKey: ["analysis-report", pid],
    queryFn: () =>
      get<AnalysisReport>(`/api/v1/projects/${pid}/analysis/report`),
    enabled: !!pid && ready,
  });

export const useKbDoc = (pid: string, name: string | null) =>
  useQuery({
    queryKey: ["analysis-kb", pid, name],
    queryFn: () =>
      get<string>(
        `/api/v1/projects/${pid}/analysis/kb/${encodeURIComponent(name!)}`,
      ),
    enabled: !!pid && !!name,
    staleTime: Infinity, // a written kb doc only changes on re-analysis
  });

export const useAnalysisStart = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (filename?: string) =>
      post<{ ok: boolean }>(
        `/api/v1/projects/${pid}/analysis/start${filename ? `?filename=${encodeURIComponent(filename)}` : ""}`,
        {},
      ),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["analysis-status", pid] });
      qc.invalidateQueries({ queryKey: ["drive", pid] });
      notifications.show({
        color: "green",
        message: "Analysis dispatched — the autopsy is running",
      });
    },
    onError: notifyErr,
  });
};

// STEP 1.5 confirm (proceed — an installer CAN be the artwork) / cancel (decline / stop).
export const useAnalysisConfirm = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      post<{ ok: boolean }>(`/api/v1/projects/${pid}/analysis/confirm`, {}),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["analysis-status", pid] });
      qc.invalidateQueries({ queryKey: ["drive", pid] });
      notifications.show({
        color: "green",
        message: "Confirmed — analysis resuming",
      });
    },
    onError: notifyErr,
  });
};

export const useAnalysisCancel = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      post<{ ok: boolean }>(`/api/v1/projects/${pid}/analysis/cancel`, {}),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["analysis-status", pid] });
      qc.invalidateQueries({ queryKey: ["drive", pid] });
      notifications.show({ color: "gray", message: "Analysis cancelled" });
    },
    onError: notifyErr,
  });
};

// --- helpers: stock <drive>/helpers/ from the tools library ------------------
export interface HelperEntry {
  id: string;
  source: string;
  sha256: string;
  files: string[];
  present: boolean;
}

export interface HelperCandidate {
  id: string;
  name: string;
  version: string;
  variant: string;
  card: ToolCard;
}

export interface HelperSuggestionRow {
  suggested: string; // the runtime name the analysis asked for
  candidates: HelperCandidate[];
  resolved: string[]; // candidate ids already on the drive
}

export interface HelperSuggestions {
  base_os: string;
  tools: HelperSuggestionRow[];
}

// every suggestion that HAS a candidate is stocked (or there are none at all)
export const helpersComplete = (s?: HelperSuggestions) =>
  !!s &&
  s.tools.every((t) => t.candidates.length === 0 || t.resolved.length > 0);

export const useHelpers = (pid: string) =>
  useQuery({
    queryKey: ["helpers", pid],
    queryFn: () =>
      get<{ helpers: HelperEntry[] }>(`/api/v1/projects/${pid}/helpers`).then(
        (r) => r.helpers,
      ),
    enabled: !!pid,
    refetchOnWindowFocus: true,
  });

export const useHelperSuggestions = (pid: string) =>
  useQuery({
    queryKey: ["helper-suggestions", pid],
    queryFn: () =>
      get<HelperSuggestions>(`/api/v1/projects/${pid}/helpers/suggestions`),
    enabled: !!pid,
    refetchOnWindowFocus: true,
  });

export interface HelperResolveResult {
  added: { id: string; file: string; sha256: string }[];
  skipped: { suggested: string; reason: string }[];
}

const invalidateHelpers = (
  qc: ReturnType<typeof useQueryClient>,
  pid: string,
) => {
  qc.invalidateQueries({ queryKey: ["helpers", pid] });
  qc.invalidateQueries({ queryKey: ["helper-suggestions", pid] });
  qc.invalidateQueries({ queryKey: ["drive", pid] });
  qc.invalidateQueries({ queryKey: ["datalink", pid] }); // the CD grafts helpers/ — it's stale now
};

export const useHelperResolveAll = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      post<HelperResolveResult>(`/api/v1/projects/${pid}/helpers/resolve`, {}),
    onSuccess: (r) => {
      invalidateHelpers(qc, pid);
      const added = r.added.map((a) => a.id).join(", ");
      notifications.show({
        color: r.skipped.length ? "yellow" : "green",
        message:
          (added ? `Stocked ${added}` : "Nothing new to stock") +
          (r.skipped.length
            ? ` — skipped: ${r.skipped.map((s) => s.suggested).join(", ")}`
            : ""),
      });
    },
    onError: notifyErr,
  });
};

export const useHelperAdd = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (toolId: string) =>
      post<{ id: string }>(`/api/v1/projects/${pid}/helpers/${toolId}`, {}),
    onSuccess: (r) => {
      invalidateHelpers(qc, pid);
      notifications.show({
        color: "green",
        message: `Helper ${r.id} on the drive`,
      });
    },
    onError: notifyErr,
  });
};

export const useHelperRemove = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (toolId: string) =>
      del<{ removed: string }>(`/api/v1/projects/${pid}/helpers/${toolId}`),
    onSuccess: (r) => {
      invalidateHelpers(qc, pid);
      notifications.show({
        color: "gray",
        message: `Helper ${r.removed} removed`,
      });
    },
    onError: notifyErr,
  });
};

// --- stage 3: exhibition bundles + promote -----------------------------------
export interface Bundle {
  name: string;
  ok: boolean;
  files: number;
}

export const useBundles = (pid: string) =>
  useQuery({
    queryKey: ["bundles", pid],
    queryFn: () =>
      get<{ bundles: Bundle[] }>(`/api/v1/projects/${pid}/bundles`).then(
        (r) => r.bundles,
      ),
    enabled: !!pid,
    refetchOnWindowFocus: true,
  });

export interface PromoteBody {
  plugin_id: string;
  instance_id?: string;
  include_base?: boolean;
  include_archive?: boolean;
}

export interface PromoteResult {
  bundle: string;
  path: string;
  profile: string; // thin | fat | plugin-only
  ready_snapshot: string;
  notes: string[];
}

export const usePromote = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: PromoteBody) =>
      post<PromoteResult>(`/api/v1/projects/${pid}/promote`, body),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["bundles", pid] });
      qc.invalidateQueries({ queryKey: ["drive", pid] });
      qc.invalidateQueries({ queryKey: ["savepoints", pid] }); // promotion auto-creates one
      notifications.show({
        color: "green",
        message: `Bundle ${r.bundle} exported (${r.profile})`,
      });
    },
    onError: notifyErr,
  });
};

// --- git save-points over the drive workspace ---------------------------------
export interface Savepoint {
  commit: string;
  at: string; // iso-strict
  label: string;
}

export const useSavepoints = (pid: string) =>
  useQuery({
    queryKey: ["savepoints", pid],
    queryFn: () =>
      get<{ savepoints: Savepoint[] }>(
        `/api/v1/projects/${pid}/savepoints`,
      ).then((r) => r.savepoints),
    enabled: !!pid,
    refetchOnWindowFocus: true,
  });

export const useSavepointCreate = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (label: string) =>
      post<{ commit: string; label: string; clean: boolean }>(
        `/api/v1/projects/${pid}/savepoints`,
        { label },
      ),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["savepoints", pid] });
      notifications.show({
        color: r.clean ? "gray" : "green",
        message: r.clean
          ? "Nothing changed since the last save-point"
          : `Save-point ${r.commit.slice(0, 9)} created`,
      });
    },
    onError: notifyErr,
  });
};

export const useSavepointRestore = (pid: string) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (commit: string) =>
      post<{ restored: string; safety_net: string; head: string }>(
        `/api/v1/projects/${pid}/savepoints/${commit}/restore`,
        {},
      ),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ["savepoints", pid] });
      qc.invalidateQueries({ queryKey: ["drive", pid] });
      notifications.show({
        color: "green",
        message: `Workspace restored to ${r.restored.slice(0, 9)} (safety net ${r.safety_net.slice(0, 9)})`,
      });
    },
    onError: notifyErr,
  });
};

// --- shared bits ---------------------------------------------------------------

// "young" = still bringing the artwork in: intake/analysis stage AND no VMs yet.
// The start flow is the project's default view then; afterwards it lives under
// the Start tab. Pre-drive projects (manifest null) never count as young.
export const isYoungProject = (
  m: DriveManifest | null | undefined,
  instanceCount: number,
) =>
  !!m &&
  (m.stage === "intake" || m.stage === "analysis") &&
  instanceCount === 0;

export const errDetail = (e: unknown): string => {
  if (isAxiosError(e)) {
    const d = (e.response?.data as { detail?: unknown } | undefined)?.detail;
    if (typeof d === "string") return d;
  }
  return String(e);
};

export const notifyErr = (e: unknown) =>
  notifications.show({ color: "red", message: errDetail(e) });

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${u[i]}`;
}
