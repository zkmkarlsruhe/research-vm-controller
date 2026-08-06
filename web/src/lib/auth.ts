import { useQuery } from "@tanstack/react-query";

import { get, post } from "./api";
import type { Role, User } from "../modules/model";

export const useMe = () =>
  useQuery({
    queryKey: ["me"],
    queryFn: () => get<User>("/api/v1/me"),
    staleTime: 60_000,
  });

export const isAdminRole = (r?: Role) => r === "admin" || r === "owner";

// Roles come SOLELY from Authentik (forward-auth) — no in-app role switching. The only
// action is a real sign-out, which ends the Authentik session.
export function useAuthActions() {
  return {
    logout: async () => {
      try {
        await post("/api/v1/auth/logout");
      } catch {
        /* no-op endpoint */
      }
      const authHost = window.location.hostname.replace(/^[^.]+/, "auth");
      window.location.href = `https://${authHost}/flows/-/default/invalidation/`;
    },
  };
}
