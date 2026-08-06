import { Alert, Badge, Group, Loader, Stack, Text, Title } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { useParams } from "react-router-dom";

import { get } from "../../lib/api";
import { isAdminRole, useMe } from "../../lib/auth";
import { ChatPanel } from "../chat/ChatPanel";
import { WbcToggle } from "../projects/WbcToggle";
import { CaptureMonitor } from "../network/CaptureMonitor"; // network monitor (single shared component)
import { HardwareCard } from "./HardwareCard";
import { CaptureCard } from "./CaptureCard"; // media capture + streaming (single shared component)
import { LogsCard } from "./LogsCard";
import { PointerPad } from "./PointerPad"; // relative pointer control (Mac OS 9 etc.)
import { ReportBug } from "../bugs/ReportBug";
import { featureEnabled } from "./capabilities"; // capability → UI registry (shared with VmDetail)
import { PowerControls, Snapshots, STATE_COLOR } from "./VmDetail";
import type { Instance } from "../model";

/**
 * Second-screen "present mode": the instance control panel WITHOUT the big VNC
 * canvas, meant to live on monitor 2 while the VM screen is fullscreen on
 * monitor 1. Opened via window.open(`/instances/{iid}/panel`) from VmDetail.
 *
 * It mounts the very SAME single, shared components as the main VmDetail view
 * (PowerControls, Snapshots, HardwareCard, CaptureCard media, CaptureMonitor
 * network, LogsCard, ChatPanel, WbcToggle, ReportBug) — everything except the
 * VmScreen canvas. Same API/TanStack queries, so both windows stay live
 * together. The route only carries the iid; we resolve the project (pid) from
 * the instance itself.
 */
export function ControlPanel() {
  const { iid = "" } = useParams();
  const me = useMe();
  const admin = isAdminRole(me.data?.role);
  const inst = useQuery({
    queryKey: ["instance", iid],
    queryFn: () => get<Instance>(`/api/v1/instances/${iid}`),
    refetchInterval: 4000,
  });

  if (inst.isLoading) return <Loader />;
  const i = inst.data;
  if (!i) {
    return (
      <Alert color="red" m="md" title="Instance not found">
        Could not load instance <code>{iid}</code>. It may have been destroyed.
      </Alert>
    );
  }
  const pid = i.project;

  return (
    <Stack p="md">
      <Group justify="space-between">
        <Group>
          <Title order={4}>{i.name || i.id}</Title>
          {i.name && (
            <Text size="sm" c="dimmed">
              <code>{i.id}</code>
            </Text>
          )}
          <Badge color={STATE_COLOR[i.state] ?? "blue"}>{i.state}</Badge>
          <Text size="sm" c="dimmed">
            control panel — base {i.base}
          </Text>
        </Group>
        <Group gap="xs">
          <ReportBug variant="prominent" />
          <PowerControls iid={iid} pid={pid} admin={admin} compact />
        </Group>
      </Group>

      {featureEnabled(i, "chat") && (
        <ChatPanel pid={pid} iid={iid} height="40vh" />
      )}

      {featureEnabled(i, "snapshots") && <Snapshots iid={iid} admin={admin} />}
      {/* PointerPad: always (cap "pointer" === always). Essential for Mac OS 9 — never hide. */}
      {featureEnabled(i, "pointer") && <PointerPad iid={iid} />}
      {featureEnabled(i, "media") && <CaptureCard iid={iid} />}
      {/* media capture + streaming */}
      {featureEnabled(i, "wbc") && <WbcToggle pid={pid} />}
      {featureEnabled(i, "hardware") && (
        <HardwareCard iid={iid} admin={admin} />
      )}
      {featureEnabled(i, "network") && <CaptureMonitor iid={iid} pid={pid} />}
      {/* network monitor (research/31) */}
      {featureEnabled(i, "logs") && (
        <LogsCard iid={iid} sources={i.log_sources} />
      )}
    </Stack>
  );
}
