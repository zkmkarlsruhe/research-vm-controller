/**
 * Breadcrumb ring-buffer — the "how did the user get here" recorder (research/35 v1).
 *
 * THE heart of "Report a problem": a small, always-on client recorder that keeps the
 * last N events in a fixed-size ring buffer so a bug report can show the *trail* —
 * recent route changes, key user actions, and API calls + their responses/errors
 * (especially the failures we keep hitting: chat 400s and the "(OWUI error …)"
 * replies). It is deliberately tiny and dependency-free:
 *
 *  - `recordRoute`  — pushed by a router hook on every navigation.
 *  - `recordAction` — pushed by feature code for notable clicks (optional, opt-in).
 *  - the axios interceptor (installed in axios.ts) pushes one `api` entry per request
 *    with method/url/status, and marks failures (4xx/5xx/network) as errors.
 *  - `window.onerror` / `unhandledrejection` push `error` entries (console errors).
 *
 * Nothing here ever throws into the app; capture must never break the UI it observes.
 * The buffer holds no secrets beyond request URLs + short body previews (response
 * bodies are previewed to a small cap), matching what an admin needs to reconstruct
 * the failure without shipping full payloads.
 */

export type CrumbKind = "route" | "action" | "api" | "error";

export interface Crumb {
  t: number; // epoch ms
  kind: CrumbKind;
  label: string;
  detail?: Record<string, unknown>;
}

const MAX = 80; // ring-buffer capacity (recent trail; older events fall off)
const BODY_PREVIEW = 400; // cap on response/error body previews kept in the trail

const ring: Crumb[] = [];

function push(
  kind: CrumbKind,
  label: string,
  detail?: Record<string, unknown>,
) {
  try {
    ring.push({ t: Date.now(), kind, label, detail });
    if (ring.length > MAX) ring.splice(0, ring.length - MAX);
  } catch {
    /* never let recording break the app */
  }
}

/** A copy of the current trail (oldest→newest) for inclusion in a bug report. */
export const getTrail = (): Crumb[] => ring.slice();

/** Clear the trail (e.g. after a report is filed). */
export const clearTrail = () => ring.splice(0, ring.length);

export const recordRoute = (path: string) => push("route", path, { path });
export const recordAction = (label: string, detail?: Record<string, unknown>) =>
  push("action", label, detail);

function preview(data: unknown): string | undefined {
  if (data == null) return undefined;
  try {
    const s = typeof data === "string" ? data : JSON.stringify(data);
    return s.length > BODY_PREVIEW ? s.slice(0, BODY_PREVIEW) + "…" : s;
  } catch {
    return undefined;
  }
}

/** Record a completed API request (success). Called from the axios interceptor. */
export function recordApiSuccess(
  method: string,
  url: string,
  status: number,
  data?: unknown,
) {
  push("api", `${method} ${url} -> ${status}`, {
    method,
    url,
    status,
    body: preview(data),
  });
}

/** Record a failed API request (4xx/5xx/network). Called from the axios interceptor. */
export function recordApiError(
  method: string,
  url: string,
  status: number | null,
  data?: unknown,
) {
  push("error", `${method} ${url} -> ${status ?? "network error"}`, {
    method,
    url,
    status,
    body: preview(data),
  });
}

let _wired = false;

/** Install the global error listeners once (call from app bootstrap). */
export function installBreadcrumbErrorHooks() {
  if (_wired || typeof window === "undefined") return;
  _wired = true;
  window.addEventListener("error", (e) => {
    push("error", `console: ${e.message}`, {
      message: e.message,
      source: e.filename,
      line: e.lineno,
      col: e.colno,
    });
  });
  window.addEventListener("unhandledrejection", (e) => {
    const reason = (e as PromiseRejectionEvent).reason;
    push("error", `unhandled: ${preview(reason) ?? "rejection"}`, {
      reason: preview(reason),
    });
  });
}

// --- current chat transcript bridge -----------------------------------------
// The ChatPanel publishes its current thread here so a bug report can include the
// transcript (incl. "(OWUI error …)" replies) of the panel the user is looking at,
// without threading props through the report modal.
let _chat: { role: string; content: string }[] = [];
export const publishChatThread = (
  thread: { role: string; content: string }[],
) => {
  _chat = thread.slice();
};
export const getChatThread = () => _chat.slice();

// --- collected client errors (a flat list, separate from the trail) ----------
// Mirrors the error crumbs but as a standalone list the report sends as
// `client_errors`, so the admin view can show "failed requests + console errors"
// distinctly from the chronological trail.
export const getClientErrors = (): Record<string, unknown>[] =>
  ring
    .filter((c) => c.kind === "error")
    .map((c) => ({ t: c.t, label: c.label, ...(c.detail ?? {}) }));
