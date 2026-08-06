import Axios, { type AxiosRequestConfig } from "axios";

import { recordApiError, recordApiSuccess } from "./breadcrumbs";

// Shared axios instance used by the orval-generated client (the mutator) and by
// any hand-written calls. Same-origin in production; the Vite dev proxy forwards
// /api to the backend during development.
export const AXIOS = Axios.create({
  baseURL: import.meta.env.VITE_API_BASE ?? "",
});

// --- breadcrumb recorder (research/35 v1) ----------------------------------
// Every API call + its response/error is pushed into the breadcrumb ring buffer
// so a bug report can show the trail of how the user got there — especially the
// failures (chat 400s, "(OWUI error …)"). Never let recording break a request:
// the interceptors only observe, then pass the value/error straight through.
const _m = (c: { method?: string }) => (c.method ?? "get").toUpperCase();
AXIOS.interceptors.response.use(
  (res) => {
    try {
      recordApiSuccess(
        _m(res.config),
        res.config.url ?? "",
        res.status,
        res.data,
      );
    } catch {
      /* noop */
    }
    return res;
  },
  (error) => {
    try {
      const cfg = error?.config ?? {};
      recordApiError(
        _m(cfg),
        cfg.url ?? "",
        error?.response?.status ?? null,
        error?.response?.data,
      );
    } catch {
      /* noop */
    }
    return Promise.reject(error);
  },
);

export const customInstance = <T>(config: AxiosRequestConfig): Promise<T> =>
  AXIOS(config).then((r) => r.data);

export default customInstance;
