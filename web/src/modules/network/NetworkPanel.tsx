import { Group, Select, Stack, Text, Title } from "@mantine/core";
import { useSearchParams } from "react-router-dom";

import { useInstances } from "../instances/hooks";
import { CaptureMonitor } from "./CaptureMonitor";

// Standalone /network route: pick any VM, then drive the full conservation
// monitor (per-host roll-up + anomalies + raw drill-down). The same component
// is also embedded in the instance view (VmDetail) where the project is known.
export function NetworkPanel() {
  const [params, setParams] = useSearchParams();
  const iid = params.get("iid");
  const instances = useInstances();
  // wbc "archive into" hook needs the owning project — resolve it from the pick
  const pid = instances.data?.find((i) => i.id === iid)?.project;

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={3}>Network</Title>
        <Select
          placeholder="pick a VM"
          data={(instances.data ?? []).map((i) => ({
            value: i.id,
            label: `${i.id} (${i.base})`,
          }))}
          value={iid}
          onChange={(v) => v && setParams({ iid: v })}
          style={{ minWidth: 240 }}
        />
      </Group>

      {!iid ? (
        <Text c="dimmed">
          Pick a VM to capture and read what its artwork tries to reach.
        </Text>
      ) : (
        <CaptureMonitor iid={iid} pid={pid} />
      )}
    </Stack>
  );
}
