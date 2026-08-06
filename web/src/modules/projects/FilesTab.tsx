import { Fragment, useRef, useState } from "react";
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
import type { FileSource, ProjectFile, ProjectFiles } from "../model";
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

const SOURCE_COLOR: Record<FileSource, string> = {
  upload: "blue",
  datalink: "teal",
  artwork: "violet",
};

// Unified file portal (research/69): ONE per-project view over the three stores
// (uploads + datalink + artwork), each with a source badge. Upload a file, download
// any file, push a file INTO a running VM, or pull a file back OUT of a VM. Everything
// is on-box — bytes move controller<->guest over the local agent path, never the edge.
export function FilesTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);

  // push target state (per file) + pull state
  const [pushKey, setPushKey] = useState<string | null>(null); // "source:key"
  const [pushTo, setPushTo] = useState<string | null>(null);
  const [pushDest, setPushDest] = useState("");
  const [pullFrom, setPullFrom] = useState<string | null>(null);
  const [guestPath, setGuestPath] = useState("");

  const files = useQuery({
    queryKey: ["files", pid],
    queryFn: () => get<ProjectFiles>(`/api/v1/projects/${pid}/files`),
    enabled: !!pid,
  });
  const instances = useInstances(pid);
  const running = (instances.data ?? []).filter((i) => i.state === "running");

  const invalidate = () => qc.invalidateQueries({ queryKey: ["files", pid] });

  const add = useMutation({
    mutationFn: (file: File) => {
      const fd = new FormData();
      fd.append("file", file);
      return AXIOS.post(`/api/v1/projects/${pid}/files`, fd).then(
        (r) => r.data,
      );
    },
    onSuccess: () => {
      invalidate();
      notifications.show({ color: "green", message: "Uploaded" });
    },
    onError: err,
  });

  const remove = useMutation({
    // only uploads are deletable via a stable REST verb; datalink deletes by name.
    mutationFn: (f: ProjectFile) =>
      f.source === "upload"
        ? del(`/api/v1/projects/${pid}/uploads/${f.key}`)
        : del(`/api/v1/projects/${pid}/datalink/${encodeURIComponent(f.key)}`),
    onSuccess: () => {
      invalidate();
      notifications.show({ color: "green", message: "Removed" });
    },
    onError: err,
  });

  const push = useMutation({
    mutationFn: (v: {
      iid: string;
      source: FileSource;
      key: string;
      dest_path: string;
    }) =>
      post(`/api/v1/instances/${v.iid}/files/push`, {
        source: v.source,
        key: v.key,
        dest_path: v.dest_path,
      }),
    onSuccess: () => {
      setPushKey(null);
      setPushTo(null);
      setPushDest("");
      notifications.show({ color: "green", message: "Pushed into the VM" });
    },
    onError: err,
  });

  const pull = useMutation({
    mutationFn: (v: { iid: string; guest_path: string }) =>
      post(`/api/v1/instances/${v.iid}/files/pull`, {
        guest_path: v.guest_path,
      }),
    onSuccess: () => {
      invalidate();
      setPullFrom(null);
      setGuestPath("");
      notifications.show({ color: "green", message: "Pulled out of the VM" });
    },
    onError: err,
  });

  const list = files.data?.files ?? [];

  return (
    <Stack>
      <Alert color="blue" variant="light" title="Files (on-box portal)">
        One view over the project's <b>uploads</b>, <b>data-link</b> folder and
        the original <b>artwork</b> bundle. Upload here, download any file, or
        move files in/out of a running VM. Transfers stay on the box (controller
        ↔ guest over the local agent path) — push-to-VM is admin-only.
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
              Upload file
            </Button>
          </Group>
          <Text size="sm" c="dimmed">
            {list.length} file(s),{" "}
            {fmtBytes(list.reduce((s, f) => s + f.size, 0))}
          </Text>
        </Group>
      </Card>

      {/* pull a file out of a running VM (guest -> host, lands in data-link) */}
      <Card withBorder>
        <Stack gap="xs">
          <Text size="sm" fw={500}>
            Pull a file out of a VM (guest → host)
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

      {list.length === 0 ? (
        <Card withBorder>
          <Text c="dimmed">
            No files yet — upload one or pull a file out of a VM.
          </Text>
        </Card>
      ) : (
        <Card withBorder>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Source</Table.Th>
                <Table.Th>Size</Table.Th>
                <Table.Th>Modified</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((f) => {
                const ref = `${f.source}:${f.key}`;
                const isPushing = pushKey === ref;
                return (
                  <Fragment key={ref}>
                    <Table.Tr>
                      <Table.Td>{f.name}</Table.Td>
                      <Table.Td>
                        <Badge
                          size="sm"
                          color={SOURCE_COLOR[f.source]}
                          variant="light"
                        >
                          {f.source}
                          {f.origin === "guest" ? " · guest" : ""}
                        </Badge>
                      </Table.Td>
                      <Table.Td>{fmtBytes(f.size)}</Table.Td>
                      <Table.Td>
                        <Text size="xs">{f.modified_at ?? "—"}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Group gap="xs" justify="flex-end">
                          <Button
                            size="xs"
                            variant="subtle"
                            component="a"
                            href={`${AXIOS.defaults.baseURL ?? ""}/api/v1/projects/${pid}/files/${f.source}/${encodeURIComponent(f.key)}/download`}
                          >
                            Download
                          </Button>
                          <Button
                            size="xs"
                            variant="subtle"
                            disabled={!running.length}
                            onClick={() => {
                              setPushKey(isPushing ? null : ref);
                              setPushDest("");
                              setPushTo(null);
                            }}
                          >
                            Push to VM
                          </Button>
                          {f.source !== "artwork" && (
                            <ActionIcon
                              color="red"
                              variant="subtle"
                              loading={
                                remove.isPending &&
                                remove.variables?.key === f.key
                              }
                              onClick={() => remove.mutate(f)}
                            >
                              ✕
                            </ActionIcon>
                          )}
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                    {isPushing && (
                      <Table.Tr>
                        <Table.Td colSpan={5}>
                          <Group
                            align="end"
                            bg="var(--mantine-color-default-hover)"
                            p="xs"
                          >
                            <Select
                              label="Into VM"
                              placeholder={
                                running.length
                                  ? "pick a running VM"
                                  : "no running VM"
                              }
                              data={running.map((i) => ({
                                value: i.id,
                                label: `${i.id} (${i.base})`,
                              }))}
                              value={pushTo}
                              onChange={setPushTo}
                              disabled={!running.length}
                              style={{ minWidth: 220 }}
                            />
                            <TextInput
                              label="Dest path in guest"
                              placeholder="C:\temp\file.bin"
                              style={{ flex: 1, minWidth: 240 }}
                              value={pushDest}
                              onChange={(e) =>
                                setPushDest(e.currentTarget.value)
                              }
                            />
                            <Button
                              loading={push.isPending}
                              disabled={!pushTo || !pushDest}
                              onClick={() =>
                                push.mutate({
                                  iid: pushTo!,
                                  source: f.source,
                                  key: f.key,
                                  dest_path: pushDest,
                                })
                              }
                            >
                              Push
                            </Button>
                          </Group>
                        </Table.Td>
                      </Table.Tr>
                    )}
                  </Fragment>
                );
              })}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </Stack>
  );
}
