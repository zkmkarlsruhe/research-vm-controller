import { AXIOS } from "./axios";

// Thin typed helpers. Module hooks call these; swap to the orval-generated
// client (src/api, `npm run gen`) when you want fully generated hooks.
export const get = <T>(url: string) => AXIOS.get<T>(url).then((r) => r.data);
export const post = <T>(url: string, body?: unknown) =>
  AXIOS.post<T>(url, body).then((r) => r.data);
export const put = <T>(url: string, body?: unknown) =>
  AXIOS.put<T>(url, body).then((r) => r.data);
export const patch = <T>(url: string, body?: unknown) =>
  AXIOS.patch<T>(url, body).then((r) => r.data);
export const del = <T>(url: string) => AXIOS.delete<T>(url).then((r) => r.data);
