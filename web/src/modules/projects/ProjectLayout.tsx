import {
  Alert,
  Badge,
  Button,
  Code,
  Group,
  Loader,
  Stack,
  Switch,
  Tabs,
  Text,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconCode,
  IconDeviceFloppy,
  IconFiles,
  IconMicroscope,
  IconPackage,
  IconPackageExport,
  IconPlugConnected,
  IconRobot,
  IconRocket,
  IconUsers,
  IconWorldWww,
} from "@tabler/icons-react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Outlet, useLocation, useNavigate, useParams } from "react-router-dom";

import { post } from "../../lib/api";
import { notifications } from "@mantine/notifications";
import { LifecycleBar } from "../drive/LifecycleBar";
import { isYoungProject, useDrive } from "../drive/hooks";
import { useInstances } from "../instances/hooks";
import { useProject, useWbcStatus, type WbcStatus } from "./hooks";

const TAB_TAILS = new Set([
  "start",
  "notes",
  "uploads",
  "datalink",
  "files",
  "wbc",
  "plugins",
  "analysis",
  "helpers",
  "bundles",
  "savepoints",
  "access-tokens",
  "members",
]);

export function ProjectLayout() {
  const { pid = "" } = useParams();
  const project = useProject(pid);
  const wbc = useWbcStatus(pid);
  const drive = useDrive(pid);
  const instances = useInstances(pid);
  const qc = useQueryClient();
  const loc = useLocation();
  const nav = useNavigate();
  // start (or wake) this project's code-server, then open the editor in a new tab
  const editor = useMutation({
    mutationFn: () =>
      post<{ path: string; url?: string }>(
        `/api/v1/projects/${pid}/code/start`,
        {},
      ),
    onSuccess: (r) => window.open(r.url ?? r.path, "_blank"),
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  // toggle the per-project wayback-cache-proxy (research/24 §5.2): enable brings
  // up the proxy+redis stack and writes its route; disable tears it down.
  const wbcToggle = useMutation({
    mutationFn: (on: boolean) =>
      post<WbcStatus>(
        `/api/v1/projects/${pid}/wbc/${on ? "enable" : "disable"}`,
        {},
      ),
    onSuccess: (r) => {
      qc.setQueryData(["wbc", pid], r);
      notifications.show({
        color: r.enabled ? "teal" : "gray",
        message: r.enabled
          ? `Wayback proxy enabled — point the guest browser at ${r.proxy}`
          : "Wayback proxy disabled",
      });
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  if (project.isLoading) return <Loader />;
  if (project.isError)
    return (
      <Alert color="red" title="No access">
        You don't have access to project “{pid}”.
      </Alert>
    );

  // active tab from the path tail; the index route shows the start flow while
  // the artwork is young (drive module decides the same way), so highlight the
  // Start tab then instead of VMs.
  const tail = loc.pathname
    .replace(`/projects/${pid}`, "")
    .replace(/^\//, "")
    .split("/")[0];
  const young = isYoungProject(drive.data, (instances.data ?? []).length);
  const active = TAB_TAILS.has(tail)
    ? tail
    : young && tail === ""
      ? "start"
      : "vms";

  const wbcOn = wbc.data?.enabled ?? false;
  // lifecycle tabs only make sense once the project has an artwork drive
  // (pre-drive projects: GET /drive 404s -> useDrive resolves null -> hide them)
  const hasDrive = !!drive.data;

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={3}>{pid}</Title>
        <Group gap="xs">
          {project.data!.groups.map((g) => (
            <Badge key={g} color="gray">
              {g}
            </Badge>
          ))}
          <Button
            size="xs"
            variant="light"
            leftSection={<IconCode size={14} />}
            loading={editor.isPending}
            onClick={() => editor.mutate()}
          >
            Open editor
          </Button>
        </Group>
      </Group>

      <LifecycleBar pid={pid} />

      <Group gap="sm" align="center">
        <IconWorldWww size={16} />
        <Tooltip label="Per-project Wayback cache proxy — serves archived web content so a legacy guest's browser can reach dead URLs">
          <Switch
            size="sm"
            label="Wayback proxy"
            checked={wbcOn}
            disabled={wbc.isLoading || wbcToggle.isPending}
            onChange={(e) => wbcToggle.mutate(e.currentTarget.checked)}
          />
        </Tooltip>
        {wbcOn && wbc.data?.proxy && (
          <Text size="xs" c="dimmed">
            guest HTTP(S) proxy: <Code>{wbc.data.proxy}</Code>
            {!wbc.data.running && " (starting…)"}
          </Text>
        )}
      </Group>

      <Tabs
        value={active}
        onChange={(v) =>
          nav(v === "vms" ? `/projects/${pid}` : `/projects/${pid}/${v}`)
        }
      >
        <Tabs.List>
          {hasDrive && (
            <Tabs.Tab value="start" leftSection={<IconRocket size={14} />}>
              Start
            </Tabs.Tab>
          )}
          <Tabs.Tab value="vms">VMs</Tabs.Tab>
          {hasDrive && (
            <Tabs.Tab
              value="analysis"
              leftSection={<IconMicroscope size={14} />}
            >
              Analysis
            </Tabs.Tab>
          )}
          {hasDrive && (
            <Tabs.Tab value="helpers" leftSection={<IconPackage size={14} />}>
              Helpers
            </Tabs.Tab>
          )}
          <Tabs.Tab value="notes">Notes</Tabs.Tab>
          <Tabs.Tab value="uploads">Uploads</Tabs.Tab>
          <Tabs.Tab value="files" leftSection={<IconFiles size={14} />}>
            Files
          </Tabs.Tab>
          <Tabs.Tab
            value="datalink"
            leftSection={<IconDeviceFloppy size={14} />}
          >
            Data-link
          </Tabs.Tab>
          <Tabs.Tab value="wbc" leftSection={<IconWorldWww size={14} />}>
            Wayback
          </Tabs.Tab>
          <Tabs.Tab
            value="plugins"
            leftSection={<IconPlugConnected size={14} />}
          >
            Plugins
          </Tabs.Tab>
          {hasDrive && (
            <Tabs.Tab
              value="bundles"
              leftSection={<IconPackageExport size={14} />}
            >
              Bundles
            </Tabs.Tab>
          )}
          {hasDrive && (
            <Tabs.Tab
              value="savepoints"
              leftSection={<IconDeviceFloppy size={14} />}
            >
              Save-points
            </Tabs.Tab>
          )}
          <Tabs.Tab value="access-tokens" leftSection={<IconRobot size={14} />}>
            Access tokens
          </Tabs.Tab>
          <Tabs.Tab value="members" leftSection={<IconUsers size={14} />}>
            Members
          </Tabs.Tab>
        </Tabs.List>
      </Tabs>

      <Outlet />
    </Stack>
  );
}
