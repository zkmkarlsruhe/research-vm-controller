import type { BaseImage } from "../model";

export function catalogGroups(bases: BaseImage[]) {
  return [
    { group: "Goldens", bases: bases.filter((b) => b.kind !== "work") },
    { group: "Work bases", bases: bases.filter((b) => b.kind === "work") },
  ]
    .filter((group) => group.bases.length > 0)
    .map(({ group, bases }) => ({
      group,
      items: bases.map((b) => ({
        value: b.id,
        label: `${b.name ?? b.id} (${b.os})${b.kind === "work" ? ` — ${b.artwork ?? "unassigned artwork"}` : ""}`,
      })),
    }));
}
