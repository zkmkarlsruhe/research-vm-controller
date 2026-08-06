import {
  Anchor,
  Badge,
  Card,
  Code,
  Group,
  Stack,
  Switch,
  Text,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { Link } from "react-router-dom";

import { useWbcStatus, useWbcToggle } from "./hooks";

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

// YYYYMMDD -> "2001" / "2001-06-20" for a friendly label.
const fmtTarget = (d?: string) =>
  d && d.length === 8
    ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}`
    : "—";

/**
 * Compact project-level Wayback-proxy control, shown at the top of the VM view and
 * the popped-out ControlPanel. It enables/disables the PROJECT's wayback-cache-proxy
 * stack (proxy + pywb + redis). It reads the shared ["wbc", pid] status and uses the
 * shared toggle mutation, so it stays in sync with the switch in the Wayback settings
 * tab — flipping one updates the other.
 *
 * "Use on this VM" (applying the proxy inside a specific guest) lives in the settings
 * tab, since it is a per-guest action, not project-wide state.
 */
export function WbcToggle({ pid }: { pid: string }) {
  const status = useWbcStatus(pid);
  const toggle = useWbcToggle(pid, err);
  const s = status.data;
  const enabled = s?.enabled ?? false;
  const running = s?.running ?? false;

  return (
    <Card withBorder>
      <Group justify="space-between" align="flex-start">
        <Stack gap={2}>
          <Group gap="xs">
            <Text fw={600}>Wayback proxy</Text>
            {enabled && running && <Badge color="green">running</Badge>}
            {enabled && !running && <Badge color="yellow">starting…</Badge>}
            {!enabled && (
              <Badge color="gray" variant="light">
                off
              </Badge>
            )}
          </Group>
          <Text size="xs" c="dimmed" maw={460}>
            Routes this project's VMs through an archived-web proxy so dead or
            Wayback-only dependencies still load. Enable it for the whole
            project here, then use it on a VM from the{" "}
            <Anchor component={Link} to={`/projects/${pid}/wbc`} size="xs">
              Wayback settings
            </Anchor>{" "}
            tab.
          </Text>
        </Stack>
        <Switch
          size="md"
          onLabel="ON"
          offLabel="OFF"
          checked={enabled}
          disabled={status.isLoading || toggle.isPending}
          onChange={(e) => toggle.mutate(e.currentTarget.checked)}
        />
      </Group>
      {enabled && (
        <Group gap="lg" mt="xs">
          {s?.proxy && (
            <Text size="xs" c="dimmed">
              guest proxy: <Code>{s.proxy}</Code>
            </Text>
          )}
          <Text size="xs" c="dimmed">
            target snapshot: {fmtTarget(s?.target_date)}
          </Text>
        </Group>
      )}
    </Card>
  );
}
