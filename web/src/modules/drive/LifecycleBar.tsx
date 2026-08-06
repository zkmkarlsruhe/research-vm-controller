import { Badge, Group, Text, ThemeIcon } from "@mantine/core";
import { IconCheck, IconChevronRight } from "@tabler/icons-react";

import { STAGES, useDrive, type Stage } from "./hooks";

// Slim horizontal lifecycle indicator: INTAKE → ANALYSIS → WORKBENCH → EXHIBITION.
// Reads the drive manifest's `stage`; hidden entirely for pre-drive projects
// (GET /drive 404 → useDrive resolves null) so old projects degrade gracefully.
export function LifecycleBar({ pid }: { pid: string }) {
  const drive = useDrive(pid);
  const m = drive.data;
  if (!m) return null;

  const current = Math.max(0, STAGES.indexOf(m.stage as Stage));
  const { title, artist } = m.artwork;

  return (
    <div>
      <Group gap={6} wrap="nowrap">
        {STAGES.map((stage, i) => {
          const done = i < current;
          const active = i === current;
          return (
            <Group key={stage} gap={6} wrap="nowrap">
              {i > 0 && <IconChevronRight size={12} style={{ opacity: 0.4 }} />}
              <Badge
                size="sm"
                variant={active ? "filled" : done ? "light" : "outline"}
                color={active ? "blue" : done ? "teal" : "gray"}
                leftSection={
                  done ? (
                    <ThemeIcon
                      size={12}
                      radius="xl"
                      color="teal"
                      variant="transparent"
                    >
                      <IconCheck size={11} />
                    </ThemeIcon>
                  ) : undefined
                }
                style={done || active ? undefined : { opacity: 0.6 }}
              >
                {stage}
              </Badge>
            </Group>
          );
        })}
      </Group>
      {(title || artist) && (
        <Text size="xs" c="dimmed" mt={4}>
          {title || "Untitled"}
          {artist ? ` — ${artist}` : ""}
        </Text>
      )}
    </div>
  );
}
