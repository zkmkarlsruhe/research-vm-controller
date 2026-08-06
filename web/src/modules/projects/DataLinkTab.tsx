import { useRef, useState } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";

import { AXIOS } from "../../lib/axios";
import { del, get, post } from "../../lib/api";
import type { DataLink } from "../model";
import { useInstances } from "../instances/hooks";

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${u[i]}`;
}

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

// Host<->guest data-link: a per-project shared folder surfaced to the guest as a
// CD-ROM (the "CD hack" — universal RO host->guest, works on XP/9x/legacy with no
// guest drivers). Drop files -> attach to a running VM -> they appear on its CD
// drive. Pull a file back out of the guest via the in-guest agent (guest->host).
export function DataLinkTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);

  // attach + pull target state
  const [attachTo, setAttachTo] = useState<string | null>(null);
  const [pullFrom, setPullFrom] = useState<string | null>(null);
  const [guestPath, setGuestPath] = useState("");

  const dl = useQuery({
    queryKey: ["datalink", pid],
    queryFn: () => get<DataLink>(`/api/v1/projects/${pid}/datalink`),
    enabled: !!pid,
  });
  const instances = useInstances(pid);
  const running = (instances.data ?? []).filter((i) => i.state === "running");

  const invalidate = () =>
    qc.invalidateQueries({ queryKey: ["datalink", pid] });

  const add = useMutation({
    mutationFn: (file: File) => {
      const fd = new FormData();
      fd.append("file", file);
      return AXIOS.post(`/api/v1/projects/${pid}/datalink`, fd).then(
        (r) => r.data,
      );
    },
    onSuccess: () => {
      invalidate();
      notifications.show({
        color: "green",
        message: "Added to data-link folder",
      });
    },
    onError: err,
  });

  const remove = useMutation({
    mutationFn: (name: string) =>
      del(`/api/v1/projects/${pid}/datalink/${encodeURIComponent(name)}`),
    onSuccess: () => {
      invalidate();
      notifications.show({ color: "green", message: "Removed" });
    },
    onError: err,
  });

  const build = useMutation({
    mutationFn: () =>
      post<{ rebuilt: boolean }>(`/api/v1/projects/${pid}/datalink/build`, {}),
    onSuccess: (r) => {
      invalidate();
      notifications.show({
        color: "green",
        message: r.rebuilt ? "ISO rebuilt" : "ISO already up to date",
      });
    },
    onError: err,
  });

  const attach = useMutation({
    mutationFn: (iid: string) =>
      post(`/api/v1/instances/${iid}/datalink/attach`, {}),
    onSuccess: () => {
      invalidate();
      setAttachTo(null);
      notifications.show({
        color: "green",
        message: "Inserted as CD into the VM",
      });
    },
    onError: err,
  });

  const detach = useMutation({
    mutationFn: (iid: string) =>
      post(`/api/v1/instances/${iid}/datalink/detach`, {}),
    onSuccess: () =>
      notifications.show({
        color: "gray",
        message: "Ejected the data-link CD",
      }),
    onError: err,
  });

  const pull = useMutation({
    mutationFn: (v: { iid: string; guest_path: string }) =>
      post(`/api/v1/instances/${v.iid}/datalink/pull`, {
        guest_path: v.guest_path,
      }),
    onSuccess: () => {
      invalidate();
      setPullFrom(null);
      setGuestPath("");
      notifications.show({
        color: "green",
        message: "Pulled file out of the VM into the folder",
      });
    },
    onError: err,
  });

  const status = dl.data?.status;

  return (
    <Stack>
      <Alert
        color="blue"
        variant="light"
        title="Host ↔ guest data-link (CD hack)"
      >
        Files dropped here are surfaced to the guest as a <b>CD-ROM</b> — the
        one share every legacy guest reads with no drivers (XP/9x/old Linux,
        read-only). Add files, then <b>Attach</b> to a running VM and they
        appear on its CD drive. Pull a file back out via the in-guest agent
        (guest → host).
      </Alert>

      <Card withBorder>
        <Group justify="space-between">
          <Group>
            <input
              ref={fileRef}
              type="file"
              style={{ display: "none" }}
              onChange={(e) => {
                const f = e.currentTarget.files?.[0];
                if (f) add.mutate(f);
                e.currentTarget.value = "";
              }}
            />
            <Button
              loading={add.isPending}
              onClick={() => fileRef.current?.click()}
            >
              Add file
            </Button>
            <Button
              variant="light"
              loading={build.isPending}
              onClick={() => build.mutate()}
            >
              Rebuild ISO
            </Button>
            {status?.stale && status.files > 0 && (
              <Badge color="orange" variant="light">
                ISO out of date — attach or rebuild
              </Badge>
            )}
          </Group>
          {status && (
            <Text size="sm" c="dimmed">
              {status.files} file(s), {fmtBytes(status.bytes)}
              {status.iso_built_at
                ? ` · ISO built ${status.iso_built_at}`
                : " · ISO not built"}
            </Text>
          )}
        </Group>
      </Card>

      {/* attach / pull controls (per running VM) */}
      <Card withBorder>
        <Group align="end">
          <Select
            label="Attach as CD into VM"
            placeholder={running.length ? "pick a running VM" : "no running VM"}
            data={running.map((i) => ({
              value: i.id,
              label: `${i.id} (${i.base})`,
            }))}
            value={attachTo}
            onChange={setAttachTo}
            disabled={!running.length}
            style={{ minWidth: 220 }}
          />
          <Button
            loading={attach.isPending}
            disabled={!attachTo}
            onClick={() => attach.mutate(attachTo!)}
          >
            Attach
          </Button>
          <Button
            variant="subtle"
            disabled={!attachTo}
            onClick={() => detach.mutate(attachTo!)}
          >
            Eject
          </Button>
        </Group>
      </Card>

      <Card withBorder>
        <Stack gap="xs">
          <Text size="sm" fw={500}>
            Pull a file out of the guest (guest → host)
          </Text>
          <Group align="end">
            <Select
              label="From VM"
              placeholder={
                running.length ? "pick a running VM" : "no running VM"
              }
              data={running.map((i) => ({
                value: i.id,
                label: `${i.id} (${i.base})`,
              }))}
              value={pullFrom}
              onChange={setPullFrom}
              disabled={!running.length}
              style={{ minWidth: 220 }}
            />
            <TextInput
              label="Guest file path"
              placeholder="C:\temp\result.txt"
              style={{ flex: 1, minWidth: 240 }}
              value={guestPath}
              onChange={(e) => setGuestPath(e.currentTarget.value)}
            />
            <Button
              loading={pull.isPending}
              disabled={!pullFrom || !guestPath}
              onClick={() =>
                pull.mutate({ iid: pullFrom!, guest_path: guestPath })
              }
            >
              Pull
            </Button>
          </Group>
        </Stack>
      </Card>

      {(dl.data?.files ?? []).length === 0 ? (
        <Card withBorder>
          <Text c="dimmed">
            Folder is empty — add a file to share it with the VM.
          </Text>
        </Card>
      ) : (
        <Card withBorder>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Size</Table.Th>
                <Table.Th>Source</Table.Th>
                <Table.Th>SHA-256</Table.Th>
                <Table.Th>Modified</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {dl.data!.files.map((f) => (
                <Table.Tr key={f.name}>
                  <Table.Td>{f.name}</Table.Td>
                  <Table.Td>{fmtBytes(f.size)}</Table.Td>
                  <Table.Td>
                    <Badge
                      size="sm"
                      color={f.source === "guest" ? "grape" : "blue"}
                      variant="light"
                    >
                      {f.source}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Tooltip label={f.sha256}>
                      <Text size="xs" ff="monospace">
                        {f.sha256.slice(0, 12)}…
                      </Text>
                    </Tooltip>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{f.modified_at}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Group gap="xs" justify="flex-end">
                      <Button
                        size="xs"
                        variant="subtle"
                        component="a"
                        href={`${AXIOS.defaults.baseURL ?? ""}/api/v1/projects/${pid}/datalink/${encodeURIComponent(f.name)}/download`}
                      >
                        Download
                      </Button>
                      <ActionIcon
                        color="red"
                        variant="subtle"
                        loading={
                          remove.isPending && remove.variables === f.name
                        }
                        onClick={() => remove.mutate(f.name)}
                      >
                        ✕
                      </ActionIcon>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </Stack>
  );
}
