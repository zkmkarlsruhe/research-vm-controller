import { useState } from "react";
import {
  Badge,
  Button,
  Card,
  Group,
  Image,
  Select,
  SimpleGrid,
  Stack,
  Text,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";

import { catalogGroups } from "../instances/catalog";
import { post } from "../../lib/api";
import { useCatalog, useInstances } from "../instances/hooks";
import { AgentBadge } from "../vm/AgentBadge";

const STATE_COLOR: Record<string, string> = {
  running: "green",
  "shut off": "gray",
};

export function VmsTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const catalog = useCatalog();
  const instances = useInstances(pid);
  const [base, setBase] = useState<string | null>(null);

  const start = useMutation({
    mutationFn: () =>
      post(`/api/v1/projects/${pid}/instances`, { base_id: base }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["instances", pid] });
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
      <Card withBorder>
        <Group align="end">
          <Select
            label="Base image"
            placeholder="pick a base"
            data={catalogGroups(catalog.data ?? [])}
            value={base}
            onChange={setBase}
            style={{ minWidth: 240 }}
          />
          <Button
            disabled={!base}
            loading={start.isPending}
            onClick={() => start.mutate()}
          >
            Start VM
          </Button>
        </Group>
      </Card>

      {(instances.data ?? []).length === 0 ? (
        <Text c="dimmed">No VMs in this project yet.</Text>
      ) : (
        <SimpleGrid cols={{ base: 1, md: 2, lg: 3 }}>
          {instances.data!.map((i) => (
            <Card
              key={i.id}
              withBorder
              shadow="sm"
              component={Link}
              to={`vm/${i.id}`}
              style={{ textDecoration: "none" }}
            >
              <Group justify="space-between">
                <Text fw={600}>{i.name || i.id}</Text>
                <Group gap={4}>
                  <AgentBadge inst={i} />
                  <Badge color={STATE_COLOR[i.state] ?? "blue"}>
                    {i.state}
                  </Badge>
                </Group>
              </Group>
              <Text size="xs" c="dimmed">
                {i.name ? (
                  <>
                    <code>{i.id}</code> ·{" "}
                  </>
                ) : null}
                base {i.base}
                {i.capturing ? " · capturing" : ""}
              </Text>
              <Image
                mt="xs"
                radius="sm"
                h={150}
                fit="contain"
                bg="dark.8"
                src={`/api/v1/instances/${i.id}/screenshot?t=${Date.now()}`}
                fallbackSrc="data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'/>"
              />
            </Card>
          ))}
        </SimpleGrid>
      )}
    </Stack>
  );
}
