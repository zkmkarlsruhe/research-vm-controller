// === host-OS profile badge ===
// A small, recognizable per-guest-OS "module" line for the instance view, derived
// purely from the backend's os / guest_os / capabilities (see capabilities.ts).
// Reads like: "Mac OS 9 / Classic — host-side control only — no in-guest agent",
// with the supported features as small badges. This is the UI face of the modular
// guest-OS layer: each OS shows up as a distinct module with its own capabilities.
import { Badge, Group, Text, Tooltip } from "@mantine/core";
import { IconCpu } from "@tabler/icons-react";

import type { Instance } from "../model";
import { hostOsProfile } from "./capabilities";

export function HostOsBadge({
  inst,
}: {
  inst: Pick<Instance, "os" | "guest_os" | "capabilities">;
}) {
  const p = hostOsProfile(inst);
  const tip =
    `Guest-OS module: ${p.name}` +
    (p.os ? ` (${p.os})` : "") +
    `\nsupports: ${p.supports.join(", ") || "—"}` +
    `\nno: ${p.missing.join(", ") || "—"}`;
  return (
    <Tooltip label={tip} multiline w={280} style={{ whiteSpace: "pre-line" }}>
      <Group gap={6} wrap="nowrap" style={{ cursor: "default" }}>
        <IconCpu size={16} />
        <Text size="sm" fw={600}>
          {p.name}
        </Text>
        <Text size="xs" c="dimmed">
          — {p.summary}
        </Text>
        {p.supports.map((s) => (
          <Badge key={s} size="xs" variant="light" color="teal">
            {s}
          </Badge>
        ))}
      </Group>
    </Tooltip>
  );
}
