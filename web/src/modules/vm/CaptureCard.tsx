import { useEffect, useRef, useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Group,
  NumberInput,
  ScrollArea,
  Stack,
  Switch,
  Table,
  Text,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import {
  IconCamera,
  IconDownload,
  IconPlayerRecordFilled,
  IconPlayerStopFilled,
  IconTrash,
  IconVolume,
  IconVolumeOff,
} from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { del, get, post } from "../../lib/api";

// Media capture + streaming for born-digital-art conservation: save stills,
// record the VM screen, and listen to the VM's audio. Mounted from VmDetail.tsx.

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

interface FileRec {
  name: string;
  size_bytes: number;
  modified: number;
}
interface RecordStatus {
  recording: boolean;
  file: string | null;
  elapsed_seconds?: number | null;
  fps?: number;
  format?: string;
  last_error?: string | null;
}
interface PeriodicStatus {
  active: boolean;
  interval: number | null;
}
interface AudioStatus {
  available: boolean;
  source: string | null;
  format: string | null;
  streaming: boolean;
  daemon?: boolean;
  sink?: string;
  sink_present?: boolean;
  hint?: string | null;
}

const kb = (n: number) =>
  n < 1024 * 1024
    ? `${(n / 1024).toFixed(0)} KB`
    : `${(n / 1048576).toFixed(1)} MB`;

export function CaptureCard({ iid }: { iid: string }) {
  return (
    <Card withBorder>
      <Text fw={600} mb="sm">
        Media capture &amp; streaming
      </Text>
      <Stack gap="md">
        <Screenshots iid={iid} />
        <Recordings iid={iid} />
        <AudioToggle iid={iid} />
      </Stack>
    </Card>
  );
}

function Screenshots({ iid }: { iid: string }) {
  const qc = useQueryClient();
  const key = ["screenshots", iid];
  const list = useQuery({
    queryKey: key,
    queryFn: () => get<FileRec[]>(`/api/v1/instances/${iid}/screenshots`),
  });
  const periodic = useQuery({
    queryKey: ["periodic", iid],
    queryFn: () =>
      get<PeriodicStatus>(`/api/v1/instances/${iid}/screenshot/periodic`),
    refetchInterval: 5000,
  });
  const [interval, setInterval] = useState<number>(30);
  const refresh = () => {
    qc.invalidateQueries({ queryKey: key });
    qc.invalidateQueries({ queryKey: ["periodic", iid] });
  };

  const capture = useMutation({
    mutationFn: () => post(`/api/v1/instances/${iid}/screenshot/save`),
    onSuccess: () => {
      notifications.show({ color: "green", message: "Screenshot saved" });
      refresh();
    },
    onError: err,
  });
  const startP = useMutation({
    mutationFn: () =>
      post(`/api/v1/instances/${iid}/screenshot/periodic/start`, { interval }),
    onSuccess: refresh,
    onError: err,
  });
  const stopP = useMutation({
    mutationFn: () => post(`/api/v1/instances/${iid}/screenshot/periodic/stop`),
    onSuccess: refresh,
    onError: err,
  });
  const remove = useMutation({
    mutationFn: (n: string) => del(`/api/v1/instances/${iid}/screenshots/${n}`),
    onSuccess: refresh,
    onError: err,
  });
  const active = periodic.data?.active;

  return (
    <div>
      <Group justify="space-between" mb="xs">
        <Group gap="xs">
          <Text fw={500} size="sm">
            Screenshots
          </Text>
          {active && (
            <Badge color="green" size="sm">
              auto / {periodic.data?.interval}s
            </Badge>
          )}
        </Group>
        <Group gap="xs">
          <Button
            size="xs"
            leftSection={<IconCamera size={14} />}
            loading={capture.isPending}
            onClick={() => capture.mutate()}
          >
            Capture
          </Button>
          <NumberInput
            size="xs"
            w={70}
            min={2}
            value={interval}
            onChange={(v) => setInterval(Number(v) || 30)}
            disabled={active}
          />
          {active ? (
            <Button
              size="xs"
              color="red"
              variant="light"
              onClick={() => stopP.mutate()}
            >
              Stop auto
            </Button>
          ) : (
            <Button size="xs" variant="light" onClick={() => startP.mutate()}>
              Auto
            </Button>
          )}
        </Group>
      </Group>
      <FileList
        iid={iid}
        files={list.data ?? []}
        kind="screenshots"
        onDelete={(n) => remove.mutate(n)}
        empty="No screenshots saved yet."
      />
    </div>
  );
}

function Recordings({ iid }: { iid: string }) {
  const qc = useQueryClient();
  const key = ["recordings", iid];
  const list = useQuery({
    queryKey: key,
    queryFn: () => get<FileRec[]>(`/api/v1/instances/${iid}/recordings`),
  });
  const status = useQuery({
    queryKey: ["record-status", iid],
    queryFn: () => get<RecordStatus>(`/api/v1/instances/${iid}/record`),
    refetchInterval: 2000,
  });
  const refresh = () => {
    qc.invalidateQueries({ queryKey: key });
    qc.invalidateQueries({ queryKey: ["record-status", iid] });
  };

  const start = useMutation({
    mutationFn: () =>
      post(`/api/v1/instances/${iid}/record/start`, {
        fps: 10,
        format: "webm",
      }),
    onSuccess: refresh,
    onError: err,
  });
  const stop = useMutation({
    mutationFn: () => post(`/api/v1/instances/${iid}/record/stop`),
    onSuccess: () => {
      notifications.show({ color: "green", message: "Recording saved" });
      refresh();
    },
    onError: err,
  });
  const remove = useMutation({
    mutationFn: (n: string) => del(`/api/v1/instances/${iid}/recordings/${n}`),
    onSuccess: refresh,
    onError: err,
  });
  const rec = status.data?.recording;

  return (
    <div>
      <Group justify="space-between" mb="xs">
        <Group gap="xs">
          <Text fw={500} size="sm">
            Screen recording
          </Text>
          {rec && (
            <Badge color="red" size="sm">
              REC {status.data?.elapsed_seconds?.toFixed(0)}s
            </Badge>
          )}
          {status.data?.last_error && (
            <Text size="xs" c="red">
              {status.data.last_error}
            </Text>
          )}
        </Group>
        {rec ? (
          <Button
            size="xs"
            color="red"
            leftSection={<IconPlayerStopFilled size={14} />}
            loading={stop.isPending}
            onClick={() => stop.mutate()}
          >
            Stop
          </Button>
        ) : (
          <Button
            size="xs"
            leftSection={<IconPlayerRecordFilled size={14} color="red" />}
            loading={start.isPending}
            onClick={() => start.mutate()}
          >
            Record
          </Button>
        )}
      </Group>
      <FileList
        iid={iid}
        files={list.data ?? []}
        kind="recordings"
        onDelete={(n) => remove.mutate(n)}
        empty="No recordings yet."
      />
    </div>
  );
}

function FileList({
  iid,
  files,
  kind,
  onDelete,
  empty,
}: {
  iid: string;
  files: FileRec[];
  kind: "screenshots" | "recordings";
  onDelete: (n: string) => void;
  empty: string;
}) {
  if (!files.length)
    return (
      <Text size="xs" c="dimmed">
        {empty}
      </Text>
    );
  return (
    <ScrollArea.Autosize mah={160}>
      <Table fz="xs">
        <Table.Tbody>
          {files.map((f) => (
            <Table.Tr key={f.name}>
              <Table.Td>{f.name}</Table.Td>
              <Table.Td style={{ whiteSpace: "nowrap" }}>
                {kb(f.size_bytes)}
              </Table.Td>
              <Table.Td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                <ActionIcon
                  size="sm"
                  variant="subtle"
                  component="a"
                  href={`/api/v1/instances/${iid}/${kind}/${f.name}`}
                  download
                  mr={4}
                >
                  <IconDownload size={14} />
                </ActionIcon>
                <ActionIcon
                  size="sm"
                  color="red"
                  variant="subtle"
                  onClick={() => onDelete(f.name)}
                >
                  <IconTrash size={14} />
                </ActionIcon>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </ScrollArea.Autosize>
  );
}

// "Enable sound" — opens a websocket to the VM-audio stream (WebM/Opus) and
// plays it via a MediaSource-backed <audio> element. Falls back to a clear note
// when the VM was not defined with a host-capturable audiodev.
function AudioToggle({ iid }: { iid: string }) {
  const status = useQuery({
    queryKey: ["audio", iid],
    queryFn: () => get<AudioStatus>(`/api/v1/instances/${iid}/audio`),
  });
  const [on, setOn] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const audioRef = useRef<HTMLAudioElement | null>(null);

  useEffect(() => {
    if (!on) return;
    setError(null);
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(
      `${proto}://${location.host}/ws/instances/${iid}/audio`,
    );
    ws.binaryType = "arraybuffer";
    wsRef.current = ws;
    // MSE only supports webm/mp4 containers — Ogg is NOT decodable here, so the
    // server muxes Opus into WebM and we feed it as audio/webm.
    const mime = 'audio/webm; codecs="opus"';
    let ms: MediaSource | null = null;
    let sb: SourceBuffer | null = null;
    const queue: ArrayBuffer[] = [];
    const flush = () => {
      if (!sb || sb.updating || !queue.length) return;
      try {
        sb.appendBuffer(queue.shift()!);
      } catch {
        /* buffer full / closed */
      }
    };
    if ("MediaSource" in window && MediaSource.isTypeSupported(mime)) {
      ms = new MediaSource();
      const audio = audioRef.current!;
      audio.src = URL.createObjectURL(ms);
      ms.addEventListener("sourceopen", () => {
        sb = ms!.addSourceBuffer(mime);
        sb.addEventListener("updateend", flush);
        ws.onmessage = (e) => {
          queue.push(e.data as ArrayBuffer);
          flush();
        };
      });
      audio.play().catch(() => setError("click again to allow audio playback"));
    } else {
      setError("browser cannot play WebM/Opus audio");
    }
    ws.onerror = () => setError("audio stream error");
    ws.onclose = (e) => {
      if (e.code === 4404)
        setError(
          "VM has no host-capturable audio (configure a capture audiodev)",
        );
      if (e.code === 4403) setError("not authorised");
    };
    return () => {
      ws.close();
      try {
        if (ms && ms.readyState === "open") ms.endOfStream();
      } catch {
        /* noop */
      }
      if (audioRef.current) audioRef.current.src = "";
    };
  }, [on, iid]);

  return (
    <div>
      <Group justify="space-between">
        <Group gap="xs">
          <Text fw={500} size="sm">
            Audio
          </Text>
          {!status.data?.available && (
            <Text size="xs" c="dimmed">
              {status.data?.hint ?? "no capture audiodev configured"}
            </Text>
          )}
          {error && (
            <Text size="xs" c="red">
              {error}
            </Text>
          )}
        </Group>
        <Switch
          size="md"
          checked={on}
          onChange={(e) => setOn(e.currentTarget.checked)}
          onLabel={<IconVolume size={14} />}
          offLabel={<IconVolumeOff size={14} />}
          label="Enable sound"
        />
      </Group>
      <audio ref={audioRef} autoPlay style={{ display: "none" }} />
    </div>
  );
}
