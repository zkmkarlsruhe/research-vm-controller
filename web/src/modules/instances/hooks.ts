import { useQuery } from "@tanstack/react-query";

import { get } from "../../lib/api";
import type { BaseImage, Instance } from "../model";

export const useInstances = (project?: string) =>
  useQuery({
    queryKey: ["instances", project ?? "all"],
    queryFn: () =>
      get<Instance[]>(
        `/api/v1/instances${project ? `?project=${project}` : ""}`,
      ),
    refetchInterval: 4000,
  });

export const useCatalog = () =>
  useQuery({
    queryKey: ["catalog"],
    queryFn: () => get<BaseImage[]>("/api/v1/catalog"),
  });
