import { useState } from "react";
import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  List,
  Loader,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  Title,
} from "@mantine/core";
import { IconPackageExport } from "@tabler/icons-react";
import { isAxiosError } from "axios";
import { useParams } from "react-router-dom";

import { useInstances } from "../instances/hooks";
import { useBoundPlugins } from "../projects/hooks";
import { errDetail, useBundles, usePromote } from "./hooks";

// Stage 3: exhibition bundles on the drive + the Promote export (research/29 + 68).
export function BundlesTab() {
  const { pid = "" } = useParams();
  const bundles = useBundles(pid);
  const plugins = useBoundPlugins(pid);
  const instances = useInstances(pid);
  const promote = usePromote(pid);

  const [plugin, setPlugin] = useState<string | null>(null);
  const [instance, setInstance] = useState<string | null>(null);
  const [includeBase, setIncludeBase] = useState(false);
  const [includeArchive, setIncludeArchive] = useState(false);

  const pluginOpts = (plugins.data ?? []).map((p) => ({
    value: p.id,
    label: p.version
      ? `${p.name} (${p.id} v${p.version})`
      : `${p.name} (${p.id})`,
  }));
  const instanceOpts = (instances.data ?? []).map((i) => ({
    value: i.id,
    label: `${i.name || i.id} — ${i.base} (${i.state})`,
  }));

  // 409 = the picked VM is still running (a live overlay copy would be torn)
  const refusedRunning =
    promote.isError &&
    isAxiosError(promote.error) &&
    promote.error.response?.status === 409;

  return (
    <Stack>
      <Title order={4}>Exhibition bundles</Title>
      <Text size="sm" c="dimmed">
        A bundle = the finished plugin + its VM artifact, exported onto the
        drive's <b>exhibition/</b> — the handoff the exhibition controller
        imports.
      </Text>

      <Card withBorder>
        <Text fw={600} mb="xs">
          Promote
        </Text>
        <Stack gap="sm">
          <Group align="end">
            <Select
              label="Plugin"
              placeholder={
                pluginOpts.length
                  ? "pick the deliverable"
                  : "no bound plugins — bind one first"
              }
              data={pluginOpts}
              value={plugin}
              onChange={setPlugin}
              disabled={!pluginOpts.length}
              style={{ minWidth: 260 }}
            />
            <Select
              label="VM instance (optional — auto-picked when omitted)"
              placeholder="auto"
              data={instanceOpts}
              value={instance}
              onChange={setInstance}
              clearable
              style={{ minWidth: 280 }}
            />
          </Group>
          <Group>
            <Switch
              size="sm"
              label="Include base image (fat profile — ships the golden qcow2, GBs)"
              checked={includeBase}
              onChange={(e) => setIncludeBase(e.currentTarget.checked)}
            />
            <Switch
              size="sm"
              label="Include conservation archive (WARCs)"
              checked={includeArchive}
              onChange={(e) => setIncludeArchive(e.currentTarget.checked)}
            />
          </Group>
          <Group>
            <Button
              leftSection={<IconPackageExport size={16} />}
              loading={promote.isPending}
              disabled={!plugin}
              onClick={() =>
                promote.mutate({
                  plugin_id: plugin!,
                  instance_id: instance ?? undefined,
                  include_base: includeBase,
                  include_archive: includeArchive,
                })
              }
            >
              Promote
            </Button>
            <Text size="xs" c="dimmed">
              The VM must be stopped — a live overlay copy would be torn.
            </Text>
          </Group>

          {refusedRunning && (
            <Alert color="red" title="Refused — VM still running">
              {errDetail(promote.error)} Stop the instance (VMs tab), then
              promote again.
            </Alert>
          )}

          {promote.data && (
            <Alert
              color="teal"
              title={`Exported ${promote.data.bundle} (${promote.data.profile})`}
            >
              <Stack gap={4}>
                {promote.data.ready_snapshot && (
                  <Text size="sm">
                    Ready snapshot: <b>{promote.data.ready_snapshot}</b>
                  </Text>
                )}
                {promote.data.notes.length > 0 && (
                  <List size="sm" spacing={2}>
                    {promote.data.notes.map((n, i) => (
                      <List.Item key={i}>{n}</List.Item>
                    ))}
                  </List>
                )}
              </Stack>
            </Alert>
          )}
        </Stack>
      </Card>

      <Card withBorder>
        <Text fw={600} mb="xs">
          On the drive
        </Text>
        {bundles.isLoading ? (
          <Loader size="sm" />
        ) : (bundles.data ?? []).length === 0 ? (
          <Text c="dimmed" size="sm">
            No bundles exported yet.
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Bundle</Table.Th>
                <Table.Th>Checksums</Table.Th>
                <Table.Th>Files</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {bundles.data!.map((b) => (
                <Table.Tr key={b.name}>
                  <Table.Td>
                    <Text fw={500}>{b.name}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge
                      size="sm"
                      color={b.ok ? "teal" : "red"}
                      variant="light"
                    >
                      {b.ok ? "verify ok" : "verify FAILED"}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{b.files}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>
    </Stack>
  );
}
