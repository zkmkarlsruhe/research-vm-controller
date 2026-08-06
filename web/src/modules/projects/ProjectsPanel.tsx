import { useState } from "react";
import {
  Button,
  Card,
  Group,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { get, post } from "../../lib/api";
import type { Project } from "../model";
import { WbcAdminPanel } from "./WbcAdminPanel";

// Example module = data hooks + a panel. Copy this folder to add a feature.
export const useProjects = () =>
  useQuery({
    queryKey: ["projects"],
    queryFn: () => get<Project[]>("/api/v1/projects"),
  });

export function ProjectsPanel() {
  const qc = useQueryClient();
  const projects = useProjects();
  const [name, setName] = useState("");

  const create = useMutation({
    mutationFn: (id: string) => post("/api/v1/projects", { id }),
    onSuccess: () => {
      setName("");
      qc.invalidateQueries({ queryKey: ["projects"] });
      notifications.show({ message: "Project created", color: "green" });
    },
    onError: (e: any) =>
      notifications.show({
        message: e?.response?.data?.detail ?? String(e),
        color: "red",
      }),
  });

  return (
    <Stack>
      <Title order={3}>Projects</Title>
      <Card withBorder>
        <Group>
          <TextInput
            placeholder="new project id (e.g. sample-work)"
            value={name}
            onChange={(e) => setName(e.currentTarget.value)}
            style={{ flex: 1 }}
          />
          <Button
            disabled={!name.trim()}
            loading={create.isPending}
            onClick={() => create.mutate(name.trim())}
          >
            Create
          </Button>
        </Group>
      </Card>

      <Card withBorder>
        {projects.isLoading ? (
          <Text c="dimmed">Loading…</Text>
        ) : (projects.data ?? []).length === 0 ? (
          <Text c="dimmed">No projects yet.</Text>
        ) : (
          <Table highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Project</Table.Th>
                <Table.Th>VMs</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {projects.data!.map((p) => (
                <Table.Tr key={p.id}>
                  <Table.Td>{p.id}</Table.Td>
                  <Table.Td>{p.instances}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>

      {/* Admin-only stack-wide wayback-proxy control (renders null for researchers). */}
      <WbcAdminPanel />
    </Stack>
  );
}
