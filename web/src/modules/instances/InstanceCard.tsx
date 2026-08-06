import { useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Collapse,
  Group,
  Image,
  NumberInput,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { IconTrash, IconCamera, IconSettings } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";

import { del, get, post, put } from "../../lib/api";
import type { Instance, PowerActionName, Settings } from "../model";

const STATE_COLOR: Record<string, string> = {
  running: "green",
  "shut off": "gray",
  paused: "yellow",
  undefined: "red",
};

function err(e: any) {
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });
}

export function InstanceCard({ inst }: { inst: Instance }) {
  const qc = useQueryClient();
  const invalidate = () => qc.invalidateQueries({ queryKey: ["instances"] });
  const [showSettings, setShowSettings] = useState(false);
  const [shot, setShot] = useState<number>(0);

  const power = useMutation({
    mutationFn: (action: PowerActionName) =>
      post(`/api/v1/instances/${inst.id}/power`, { action }),
    onSuccess: invalidate,
    onError: err,
  });
  const destroy = useMutation({
    mutationFn: () => del(`/api/v1/instances/${inst.id}`),
    onSuccess: invalidate,
    onError: err,
  });

  return (
    <Card withBorder shadow="sm" w={360}>
      <Group justify="space-between" mb="xs">
        <Text fw={600}>{inst.name || inst.id}</Text>
        <Badge color={STATE_COLOR[inst.state] ?? "blue"}>{inst.state}</Badge>
      </Group>
      <Text size="xs" c="dimmed">
        {inst.name ? (
          <>
            <code>{inst.id}</code> ·{" "}
          </>
        ) : null}
        {inst.project} · base {inst.base}
        {inst.capturing ? " · capturing" : ""}
      </Text>

      <Image
        mt="xs"
        radius="sm"
        h={180}
        fit="contain"
        bg="dark.8"
        src={`/api/v1/instances/${inst.id}/screenshot?t=${shot}`}
        fallbackSrc="data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'/>"
      />

      <Group gap="xs" mt="xs">
        <Button size="xs" onClick={() => power.mutate("start")}>
          Start
        </Button>
        <Button
          size="xs"
          variant="light"
          onClick={() => power.mutate("restart")}
        >
          Restart
        </Button>
        <Button
          size="xs"
          color="orange"
          variant="light"
          onClick={() => power.mutate("reset")}
        >
          Hard reboot
        </Button>
        <Button
          size="xs"
          color="red"
          variant="light"
          onClick={() => power.mutate("stop")}
        >
          Stop
        </Button>
      </Group>

      <Group gap="xs" mt="xs">
        <Button
          size="xs"
          variant="default"
          component={Link}
          to={`/screen?iid=${inst.id}`}
        >
          Screen
        </Button>
        <Button
          size="xs"
          variant="default"
          component={Link}
          to={`/network?iid=${inst.id}`}
        >
          Network
        </Button>
        <Tooltip label="Refresh screenshot">
          <ActionIcon variant="default" onClick={() => setShot(Date.now())}>
            <IconCamera size={16} />
          </ActionIcon>
        </Tooltip>
        <Tooltip label="Settings">
          <ActionIcon
            variant="default"
            onClick={() => setShowSettings((s) => !s)}
          >
            <IconSettings size={16} />
          </ActionIcon>
        </Tooltip>
        <Tooltip label="Destroy">
          <ActionIcon
            color="red"
            variant="light"
            onClick={() => destroy.mutate()}
          >
            <IconTrash size={16} />
          </ActionIcon>
        </Tooltip>
      </Group>

      <Collapse expanded={showSettings}>
        <SettingsEditor iid={inst.id} />
        <Snapshots iid={inst.id} />
      </Collapse>
    </Card>
  );
}

function SettingsEditor({ iid }: { iid: string }) {
  const s = useQuery({
    queryKey: ["settings", iid],
    queryFn: () => get<Settings>(`/api/v1/instances/${iid}/settings`),
  });
  const [mem, setMem] = useState<number | "">("");
  const [cpu, setCpu] = useState<number | "">("");
  const save = useMutation({
    mutationFn: (body: any) => put(`/api/v1/instances/${iid}/settings`, body),
    onSuccess: () =>
      notifications.show({
        color: "green",
        message: "Settings saved (effective next boot)",
      }),
    onError: err,
  });
  if (!s.data) return null;
  return (
    <Stack gap="xs" mt="sm">
      <Text size="sm" fw={600}>
        Settings
      </Text>
      <Group grow>
        <NumberInput
          label="Memory (MB)"
          defaultValue={s.data.memory_mb}
          onChange={(v) => setMem(v as number)}
          min={256}
          step={256}
        />
        <NumberInput
          label="vCPUs"
          defaultValue={s.data.vcpus}
          onChange={(v) => setCpu(v as number)}
          min={1}
          max={32}
        />
      </Group>
      <Switch
        label="Autostart"
        defaultChecked={s.data.autostart}
        onChange={(e) => save.mutate({ autostart: e.currentTarget.checked })}
      />
      <Button
        size="xs"
        loading={save.isPending}
        onClick={() =>
          save.mutate({
            ...(mem !== "" ? { memory_mb: mem } : {}),
            ...(cpu !== "" ? { vcpus: cpu } : {}),
          })
        }
      >
        Apply memory / vCPUs
      </Button>
    </Stack>
  );
}

function Snapshots({ iid }: { iid: string }) {
  const qc = useQueryClient();
  const key = ["snapshots", iid];
  const list = useQuery({
    queryKey: key,
    queryFn: () => get<string[]>(`/api/v1/instances/${iid}/snapshots`),
  });
  const [name, setName] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: key });
  const create = useMutation({
    mutationFn: () => post(`/api/v1/instances/${iid}/snapshots`, { name }),
    onSuccess: () => {
      setName("");
      refresh();
    },
    onError: err,
  });
  const revert = useMutation({
    mutationFn: (n: string) =>
      post(`/api/v1/instances/${iid}/snapshots/${n}/revert`),
    onSuccess: () => notifications.show({ message: "Reverted" }),
    onError: err,
  });
  const remove = useMutation({
    mutationFn: (n: string) => del(`/api/v1/instances/${iid}/snapshots/${n}`),
    onSuccess: refresh,
    onError: err,
  });
  return (
    <Stack gap="xs" mt="sm">
      <Text size="sm" fw={600}>
        Snapshots
      </Text>
      <Group>
        <TextInput
          size="xs"
          placeholder="snapshot name"
          value={name}
          onChange={(e) => setName(e.currentTarget.value)}
          style={{ flex: 1 }}
        />
        <Button
          size="xs"
          disabled={!name.trim()}
          onClick={() => create.mutate()}
        >
          Snapshot
        </Button>
      </Group>
      <Table>
        <Table.Tbody>
          {(list.data ?? []).map((n) => (
            <Table.Tr key={n}>
              <Table.Td>{n}</Table.Td>
              <Table.Td style={{ textAlign: "right" }}>
                <Button
                  size="compact-xs"
                  variant="light"
                  mr="xs"
                  onClick={() => revert.mutate(n)}
                >
                  Revert
                </Button>
                <ActionIcon
                  size="sm"
                  color="red"
                  variant="subtle"
                  onClick={() => remove.mutate(n)}
                >
                  <IconTrash size={14} />
                </ActionIcon>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Stack>
  );
}
