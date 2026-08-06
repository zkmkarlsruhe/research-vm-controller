import { useState } from "react";
import {
  Badge,
  Button,
  Card,
  Group,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { get, post } from "../../lib/api";
import { isAdminRole, useMe } from "../../lib/auth";

interface ProjectRow {
  id: string;
  groups: string[];
  instances: number;
}

export function ProjectsList() {
  const me = useMe();
  const admin = isAdminRole(me.data?.role);
  const qc = useQueryClient();
  const projects = useQuery({
    queryKey: ["projects"],
    queryFn: () => get<ProjectRow[]>("/api/v1/projects"),
  });
  const [id, setId] = useState("");
  const [groups, setGroups] = useState("");

  const create = useMutation({
    mutationFn: () =>
      post("/api/v1/projects", {
        id,
        groups: groups
          .split(",")
          .map((g) => g.trim())
          .filter(Boolean),
      }),
    onSuccess: () => {
      setId("");
      setGroups("");
      qc.invalidateQueries({ queryKey: ["projects"] });
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  return (
    <Stack>
      <Title order={3}>Projects</Title>
      {admin && (
        <Card withBorder>
          <Group align="end">
            <TextInput
              label="Project id"
              placeholder="sample-work-grp3"
              value={id}
              onChange={(e) => setId(e.currentTarget.value)}
            />
            <TextInput
              label="Groups (comma-sep)"
              placeholder="grpA, grpB"
              value={groups}
              onChange={(e) => setGroups(e.currentTarget.value)}
              style={{ flex: 1 }}
            />
            <Button
              disabled={!id.trim()}
              loading={create.isPending}
              onClick={() => create.mutate()}
            >
              Create project
            </Button>
          </Group>
        </Card>
      )}

      {(projects.data ?? []).length === 0 ? (
        <Text c="dimmed">No projects you can access.</Text>
      ) : (
        <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }}>
          {projects.data!.map((p) => (
            <Card
              key={p.id}
              withBorder
              shadow="sm"
              component={Link}
              to={`/projects/${p.id}`}
              style={{ textDecoration: "none" }}
            >
              <Group justify="space-between">
                <Text fw={600}>{p.id}</Text>
                <Badge variant="light">
                  {p.instances} VM{p.instances === 1 ? "" : "s"}
                </Badge>
              </Group>
              <Group gap={4} mt="xs">
                {p.groups.length ? (
                  p.groups.map((g) => (
                    <Badge key={g} size="sm" color="gray">
                      {g}
                    </Badge>
                  ))
                ) : (
                  <Text size="xs" c="dimmed">
                    no groups
                  </Text>
                )}
              </Group>
            </Card>
          ))}
        </SimpleGrid>
      )}
    </Stack>
  );
}
