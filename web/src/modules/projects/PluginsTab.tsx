import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Loader,
  ScrollArea,
  Stack,
  Table,
  Text,
  Title,
} from "@mantine/core";
import { IconPlugConnected, IconRefresh } from "@tabler/icons-react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";

import { notifications } from "@mantine/notifications";
import { get, post } from "../../lib/api";
import {
  useBoundPlugins,
  usePluginFiles,
  useProjectPluginState,
  type PluginBindResult,
} from "./hooks";

// Conservation-plugin tab: the author/bind loop the AI also drives over MCP.
// Files are edited in the project's code-server workspace (Open editor); this tab
// lists them, shows what's BOUND (loaded + served), the bound plugins' live state,
// and a Bind button to (re)load after editing.
export function PluginsTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const files = usePluginFiles(pid);
  const bound = useBoundPlugins(pid);
  const state = useProjectPluginState(pid);

  const refetchAll = () => {
    qc.invalidateQueries({ queryKey: ["plugin-files", pid] });
    qc.invalidateQueries({ queryKey: ["plugins-bound", pid] });
    qc.invalidateQueries({ queryKey: ["plugins-state", pid] });
  };

  const bind = useMutation({
    mutationFn: () =>
      post<PluginBindResult>(`/api/v1/projects/${pid}/plugins/bind`, {}),
    onSuccess: (r) => {
      refetchAll();
      if (r.ok) {
        notifications.show({
          color: "teal",
          message: r.loaded.length
            ? `Bound ${r.loaded.map((p) => p.id).join(", ")}`
            : "No plugins found in the workspace",
        });
      } else {
        notifications.show({
          color: "red",
          title: "Bind reported errors",
          message: r.errors.join("\n"),
        });
      }
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  // open a manifest.yaml inline (read-only preview); editing happens in code-server.
  const manifestPaths = (files.data ?? [])
    .filter((f) => f.path.endsWith("manifest.yaml"))
    .map((f) => f.path);

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={4}>Conservation plugins</Title>
        <Button
          size="xs"
          leftSection={<IconPlugConnected size={14} />}
          loading={bind.isPending}
          onClick={() => bind.mutate()}
        >
          Bind into controller
        </Button>
      </Group>

      <Text size="sm" c="dimmed">
        Author a plugin in the editor (Open editor), then <b>Bind</b> to load it
        into the controller and serve it. The AI agent does the same loop over
        MCP (plugin_spec → write_plugin_file → plugin_bind). Bound web content
        is served at <Code>/plugins/{pid}/&lt;path&gt;</Code>.
      </Text>

      {bind.data && !bind.data.ok && bind.data.errors.length > 0 && (
        <Alert
          color="red"
          title="Last bind had errors"
          icon={<IconRefresh size={16} />}
        >
          <Code block>{bind.data.errors.join("\n")}</Code>
        </Alert>
      )}

      <Card withBorder>
        <Text fw={600} mb="xs">
          Bound plugins
        </Text>
        {bound.isLoading ? (
          <Loader size="sm" />
        ) : (bound.data ?? []).length === 0 ? (
          <Text c="dimmed" size="sm">
            Nothing bound yet — author a plugin and hit Bind.
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>ID</Table.Th>
                <Table.Th>Name</Table.Th>
                <Table.Th>Version</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {bound.data!.map((p) => (
                <Table.Tr key={p.id}>
                  <Table.Td>
                    <Group gap="xs">
                      {p.id}
                      <Badge size="xs" color="teal">
                        bound
                      </Badge>
                    </Group>
                  </Table.Td>
                  <Table.Td>{p.name}</Table.Td>
                  <Table.Td>{p.version}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>

      <Card withBorder>
        <Text fw={600} mb="xs">
          Workspace files
        </Text>
        {files.isLoading ? (
          <Loader size="sm" />
        ) : (files.data ?? []).length === 0 ? (
          <Text c="dimmed" size="sm">
            Empty workspace.
          </Text>
        ) : (
          <Stack gap={4}>
            {files.data!.map((f) => (
              <Group key={f.path} justify="space-between">
                <Code>{f.path}</Code>
                <Text size="xs" c="dimmed">
                  {f.size} B
                </Text>
              </Group>
            ))}
          </Stack>
        )}
      </Card>

      {manifestPaths.length > 0 && (
        <Card withBorder>
          <Text fw={600} mb="xs">
            Manifest(s)
          </Text>
          <Stack>
            {manifestPaths.map((mp) => (
              <ManifestPreview key={mp} pid={pid} path={mp} />
            ))}
          </Stack>
        </Card>
      )}

      <Card withBorder>
        <Text fw={600} mb="xs">
          Bound plugin state
        </Text>
        <ScrollArea.Autosize mah={240}>
          <Code block>{JSON.stringify(state.data ?? {}, null, 2)}</Code>
        </ScrollArea.Autosize>
      </Card>
    </Stack>
  );
}

function ManifestPreview({ pid, path }: { pid: string; path: string }) {
  const q = useMutation({
    mutationFn: () =>
      get<{ path: string; content: string }>(
        `/api/v1/projects/${pid}/plugins/file?path=${encodeURIComponent(path)}`,
      ),
  });
  return (
    <Stack gap={4}>
      <Group justify="space-between">
        <Code>{path}</Code>
        <Button
          size="compact-xs"
          variant="subtle"
          loading={q.isPending}
          onClick={() => q.mutate()}
        >
          Show
        </Button>
      </Group>
      {q.data && <Code block>{q.data.content}</Code>}
    </Stack>
  );
}
