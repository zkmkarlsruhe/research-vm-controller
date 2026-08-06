import { Fragment, useRef, useState } from "react";
import {
  ActionIcon,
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
import type { Upload } from "../model";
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

export function UploadsTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const fileRef = useRef<HTMLInputElement>(null);

  // push-to-VM target state, keyed by upload id (one row at a time)
  const [pushFor, setPushFor] = useState<string | null>(null);
  const [target, setTarget] = useState<string | null>(null);
  const [dest, setDest] = useState("");

  const uploads = useQuery({
    queryKey: ["uploads", pid],
    queryFn: () => get<Upload[]>(`/api/v1/projects/${pid}/uploads`),
    enabled: !!pid,
  });
  const instances = useInstances(pid);
  const running = (instances.data ?? []).filter((i) => i.state === "running");

  const upload = useMutation({
    mutationFn: (file: File) => {
      const fd = new FormData();
      fd.append("file", file);
      return AXIOS.post(`/api/v1/projects/${pid}/uploads`, fd).then(
        (r) => r.data,
      );
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["uploads", pid] });
      notifications.show({ color: "green", message: "File uploaded" });
    },
    onError: err,
  });

  const remove = useMutation({
    mutationFn: (uid: string) => del(`/api/v1/projects/${pid}/uploads/${uid}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["uploads", pid] });
      notifications.show({ color: "green", message: "File deleted" });
    },
    onError: err,
  });

  const push = useMutation({
    mutationFn: (v: { iid: string; upload_id: string; dest_path: string }) =>
      post(`/api/v1/instances/${v.iid}/push-file`, {
        upload_id: v.upload_id,
        dest_path: v.dest_path,
      }),
    onSuccess: () => {
      setPushFor(null);
      setTarget(null);
      setDest("");
      notifications.show({ color: "green", message: "Pushed to VM" });
    },
    onError: err,
  });

  const openPush = (u: Upload) => {
    setPushFor(u.id);
    setTarget(running[0]?.id ?? null);
    setDest(`C:\\temp\\${u.name}`);
  };

  return (
    <Stack>
      <Card withBorder>
        <Group>
          <input
            ref={fileRef}
            type="file"
            style={{ display: "none" }}
            onChange={(e) => {
              const f = e.currentTarget.files?.[0];
              if (f) upload.mutate(f);
              e.currentTarget.value = "";
            }}
          />
          <Button
            loading={upload.isPending}
            onClick={() => fileRef.current?.click()}
          >
            Upload file
          </Button>
          <Text size="sm" c="dimmed">
            Stored per-project; push into a running VM for the research
            workflow.
          </Text>
        </Group>
      </Card>

      {(uploads.data ?? []).length === 0 ? (
        <Card withBorder>
          <Text c="dimmed">No uploads yet.</Text>
        </Card>
      ) : (
        <Card withBorder>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Size</Table.Th>
                <Table.Th>SHA-256</Table.Th>
                <Table.Th>Uploaded</Table.Th>
                <Table.Th>By</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {uploads.data!.map((u) => (
                <Fragment key={u.id}>
                  <Table.Tr>
                    <Table.Td>{u.name}</Table.Td>
                    <Table.Td>{fmtBytes(u.size)}</Table.Td>
                    <Table.Td>
                      <Tooltip label={u.sha256}>
                        <Text size="xs" ff="monospace">
                          {u.sha256.slice(0, 12)}…
                        </Text>
                      </Tooltip>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{u.uploaded_at}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs">{u.by}</Text>
                    </Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button
                          size="xs"
                          variant="light"
                          onClick={() => openPush(u)}
                        >
                          Push to VM
                        </Button>
                        <ActionIcon
                          color="red"
                          variant="subtle"
                          loading={
                            remove.isPending && remove.variables === u.id
                          }
                          onClick={() => remove.mutate(u.id)}
                        >
                          ✕
                        </ActionIcon>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                  {pushFor === u.id && (
                    <Table.Tr>
                      <Table.Td colSpan={6}>
                        <Group align="end">
                          <Select
                            label="Running VM"
                            placeholder={
                              running.length ? "pick a VM" : "no running VM"
                            }
                            data={running.map((i) => ({
                              value: i.id,
                              label: `${i.id} (${i.base})`,
                            }))}
                            value={target}
                            onChange={setTarget}
                            disabled={!running.length}
                            style={{ minWidth: 200 }}
                          />
                          <TextInput
                            label="Destination path"
                            style={{ flex: 1, minWidth: 220 }}
                            value={dest}
                            onChange={(e) => setDest(e.currentTarget.value)}
                          />
                          <Button
                            loading={push.isPending}
                            disabled={!target || !dest}
                            onClick={() =>
                              push.mutate({
                                iid: target!,
                                upload_id: u.id,
                                dest_path: dest,
                              })
                            }
                          >
                            Push
                          </Button>
                          <Button
                            variant="subtle"
                            onClick={() => setPushFor(null)}
                          >
                            Cancel
                          </Button>
                        </Group>
                      </Table.Td>
                    </Table.Tr>
                  )}
                </Fragment>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </Stack>
  );
}
