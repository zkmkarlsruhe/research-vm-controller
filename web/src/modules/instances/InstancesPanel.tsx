import { useState } from "react";
import {
  Button,
  Card,
  Group,
  Select,
  SimpleGrid,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { post } from "../../lib/api";
import { useProjects } from "../projects/ProjectsPanel";
import { InstanceCard } from "./InstanceCard";
import { useCatalog, useInstances } from "./hooks";

export function InstancesPanel() {
  const qc = useQueryClient();
  const projects = useProjects();
  const catalog = useCatalog();
  const instances = useInstances();
  const [project, setProject] = useState<string | null>(null);
  const [base, setBase] = useState<string | null>(null);

  const start = useMutation({
    mutationFn: () =>
      post(`/api/v1/projects/${project}/instances`, { base_id: base }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["instances"] });
      notifications.show({ color: "green", message: "VM cloned & booting" });
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  return (
    <Stack>
      <Title order={3}>VMs</Title>
      <Card withBorder>
        <Group align="end">
          <Select
            label="Project"
            placeholder="pick a project"
            data={(projects.data ?? []).map((p) => p.id)}
            value={project}
            onChange={setProject}
            style={{ minWidth: 200 }}
          />
          <Select
            label="Base image"
            placeholder="pick a base"
            data={(catalog.data ?? []).map((b) => ({
              value: b.id,
              label: `${b.id} (${b.os})`,
            }))}
            value={base}
            onChange={setBase}
            style={{ minWidth: 220 }}
          />
          <Button
            disabled={!project || !base}
            loading={start.isPending}
            onClick={() => start.mutate()}
          >
            Start VM
          </Button>
        </Group>
      </Card>

      {(instances.data ?? []).length === 0 ? (
        <Text c="dimmed">
          No VMs running. Clone a base into a project above.
        </Text>
      ) : (
        <SimpleGrid cols={{ base: 1, md: 2, xl: 3 }}>
          {instances.data!.map((i) => (
            <InstanceCard key={i.id} inst={i} />
          ))}
        </SimpleGrid>
      )}
    </Stack>
  );
}
