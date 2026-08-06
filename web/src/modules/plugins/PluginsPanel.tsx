import {
  Button,
  Card,
  Code,
  Group,
  Stack,
  Table,
  Text,
  Title,
} from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { get, post } from "../../lib/api";
import type { Plugin } from "../model";

export function PluginsPanel() {
  const qc = useQueryClient();
  const plugins = useQuery({
    queryKey: ["plugins"],
    queryFn: () => get<Plugin[]>("/api/v1/plugins"),
  });
  const state = useQuery({
    queryKey: ["plugins-state"],
    queryFn: () => get<Record<string, unknown>>("/api/v1/plugins/state"),
  });
  const reload = useMutation({
    mutationFn: () => post("/api/v1/plugins/reload"),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["plugins"] });
      qc.invalidateQueries({ queryKey: ["plugins-state"] });
    },
  });

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={3}>Plugins</Title>
        <Button
          size="xs"
          loading={reload.isPending}
          onClick={() => reload.mutate()}
        >
          Reload
        </Button>
      </Group>
      <Card withBorder>
        {(plugins.data ?? []).length === 0 ? (
          <Text c="dimmed">
            No plugins loaded. Scaffold one with{" "}
            <Code>rvmc plugin new &lt;name&gt;</Code>.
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
              {plugins.data!.map((p) => (
                <Table.Tr key={p.id}>
                  <Table.Td>{p.id}</Table.Td>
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
          Plugin state
        </Text>
        <Code block>{JSON.stringify(state.data ?? {}, null, 2)}</Code>
      </Card>
    </Stack>
  );
}
