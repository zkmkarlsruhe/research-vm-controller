// === log viewer ===
// A "Logs" tab for the instance view: surface a VM's host-side logs (the
// libvirt/qemu domain log, the project's container logs, the rvmc controller's
// own journal filtered to this VM, and the project's plugin load errors) and its
// guest-side logs (the in-guest agent + app/crash logs like Dr. Watson via the
// agentbox, plus the Windows System / Application / Security event logs). Source
// selector + tail size + refresh + a basic text filter. Self-contained new
// component (kept out of VmDetail's big file so the merge stays clean) — drop a
// single <LogsCard iid={iid} /> into the instance view to mount it.
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import {
  Badge,
  Button,
  Card,
  Group,
  Loader,
  NumberInput,
  ScrollArea,
  SegmentedControl,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { IconRefresh } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";

import { get } from "../../lib/api";
import type { Instance } from "../model";

// the host-side log endpoint shape: instance_logs() -> {source, domain, project, logs[]}
type HostLogs = {
  source: string;
  domain: string;
  project: string;
  logs: { name: string; text: string }[];
};
// the guest event-log endpoint shape: guest_event_log() -> {log, events[], error?, via?}
type GuestEvent = {
  record: number;
  level: string;
  time: string;
  source: string;
  event_id: number;
  message: string;
};
type GuestEventLog = {
  log: string;
  events: GuestEvent[];
  error?: string | null;
  via?: string | null;
};

// the source selector encodes both *which* backend (host vs guest) AND the arg.
type Source =
  | "qemu" // host: libvirt/qemu domain log
  | "containers" // host: project container logs (code-server + wbc stack)
  | "rvmc" // host: the controller's own journal, filtered to this VM
  | "plugins" // host: this project's plugin registry load errors/tracebacks
  | "agentbox" // guest: agent + app/crash logs (Dr. Watson, app *.log) via the agent
  | "journald" // guest (Linux): in-guest journald/syslog tail via the agent
  | "win:System" // guest: Windows System event log
  | "win:Application" // guest: Windows Application event log
  | "win:Security"; // guest: Windows Security event log

// research/32: the log viewer no longer hardcodes every source. The backend's
// instance_view exposes `log_sources` for the instance's guest OS — host sources
// (qemu/containers/rvmc/plugins) are always present; the guest sources
// (agentbox / journald / win:*) only appear when the OS supports them. So Mac OS 9
// shows only the host sources, Windows-with-agent shows the full set, Linux swaps
// win:* for journald, and an agentless Win10 shows host sources only.
const HOST_SOURCES: Source[] = ["qemu", "containers", "rvmc", "plugins"];
const SOURCE_LABEL: Record<Source, string> = {
  qemu: "qemu",
  containers: "containers",
  rvmc: "rvmc",
  plugins: "plugins",
  agentbox: "agentbox",
  journald: "journald",
  "win:System": "Win: System",
  "win:Application": "Win: Application",
  "win:Security": "Win: Security",
};

const LEVEL_COLOR: Record<string, string> = {
  Error: "red",
  Warning: "yellow",
  Information: "blue",
  AuditFailure: "red",
  AuditSuccess: "teal",
};

const LIVE_INTERVAL = 3000; // poll cadence for the "Live" auto-tail toggle

export function LogsCard({
  iid,
  sources,
}: {
  iid: string;
  sources?: string[];
}) {
  const [source, setSource] = useState<Source>("qemu");
  const [lines, setLines] = useState<number>(200);
  const [filter, setFilter] = useState("");
  const [live, setLive] = useState(false);

  // research/32: which sources this guest OS actually has. The caller normally
  // passes `sources` (the instance's log_sources — host sources always; guest
  // sources only when the OS supports them, so Mac OS 9 shows no win:*). When
  // omitted we fetch the instance ourselves and default to host-only until it
  // loads, so we never offer a guest source the OS lacks.
  const inst = useQuery({
    queryKey: ["instance", iid],
    queryFn: () => get<Instance>(`/api/v1/instances/${iid}`),
    enabled: sources == null,
  });
  const allowed: Source[] = useMemo(() => {
    const ls = (sources ?? inst.data?.log_sources) as Source[] | undefined;
    return ls && ls.length ? ls : HOST_SOURCES;
  }, [sources, inst.data]);

  // if the selected source isn't valid for this OS (e.g. we defaulted to a win:*
  // before the instance loaded, or switched VMs), fall back to the first source.
  useEffect(() => {
    if (!allowed.includes(source)) setSource(allowed[0] ?? "qemu");
  }, [allowed, source]);

  // win:* go through the event-log endpoint; everything else (incl. agentbox /
  // journald) is the host instance_logs endpoint.
  const isGuest = source.startsWith("win:");
  const winLog = isGuest ? source.slice(4) : "";

  const host = useQuery({
    queryKey: ["instance-logs", iid, source, lines],
    enabled: !isGuest && allowed.includes(source),
    refetchInterval: live && !isGuest ? LIVE_INTERVAL : false,
    queryFn: () =>
      get<HostLogs>(
        `/api/v1/instances/${iid}/logs?source=${source}&lines=${lines}`,
      ),
  });
  const guest = useQuery({
    queryKey: ["instance-eventlog", iid, winLog, lines],
    enabled: isGuest,
    refetchInterval: live && isGuest ? LIVE_INTERVAL : false,
    queryFn: () =>
      get<GuestEventLog>(
        `/api/v1/instances/${iid}/guest/eventlog?log=${winLog}&count=${lines}`,
      ),
  });
  const active = isGuest ? guest : host;

  return (
    <Card withBorder>
      <Group justify="space-between" mb="xs">
        <Title order={6}>
          Logs{" "}
          <Text span size="xs" c="dimmed">
            — host (qemu / containers / rvmc / plugins)
            {allowed.some((s) => !HOST_SOURCES.includes(s))
              ? ` + guest (${allowed
                  .filter((s) => !HOST_SOURCES.includes(s))
                  .map((s) => SOURCE_LABEL[s])
                  .join(" / ")})`
              : ` — ${inst.data?.guest_os ?? "this guest OS"} has no in-guest log sources`}
          </Text>
        </Title>
        <Group gap="xs">
          <Switch
            size="xs"
            label="Live"
            checked={live}
            onChange={(e) => setLive(e.currentTarget.checked)}
            aria-label="live auto-tail"
          />
          <NumberInput
            size="xs"
            w={110}
            min={10}
            max={1000}
            step={50}
            value={lines}
            onChange={(v) => setLines(typeof v === "number" ? v : 200)}
            label={undefined}
            aria-label="tail size"
          />
          <Button
            size="xs"
            variant="light"
            leftSection={<IconRefresh size={14} />}
            loading={active.isFetching}
            onClick={() => active.refetch()}
          >
            Refresh
          </Button>
        </Group>
      </Group>

      <SegmentedControl
        size="xs"
        fullWidth
        mb="xs"
        value={source}
        onChange={(v) => setSource(v as Source)}
        data={allowed.map((s) => ({ label: SOURCE_LABEL[s], value: s }))}
      />

      <TextInput
        size="xs"
        mb="xs"
        placeholder="filter (substring; case-insensitive)"
        value={filter}
        onChange={(e) => setFilter(e.currentTarget.value)}
      />

      {/* fixed-height shell so switching source / loading never collapses+regrows
          the card — that height change is what scrolled the whole page. */}
      <div style={{ minHeight: 420 }}>
        {active.isLoading ? (
          <Loader size="sm" />
        ) : active.isError ? (
          <Text size="xs" c="red">
            {(active.error as any)?.response?.data?.detail ??
              "failed to load logs"}
          </Text>
        ) : isGuest ? (
          <GuestEventTable data={guest.data} filter={filter} />
        ) : (
          <HostLogView data={host.data} filter={filter} source={source} />
        )}
      </div>
    </Card>
  );
}

// host logs: one monospace block per file/container, with the substring filter
// applied per-line so a noisy qemu/redis log narrows to the lines that matter.
// These are chronological (newest at the BOTTOM), so we auto-tail: on a
// view-change (source/tail/filter) we pin to the bottom, and on a Live refresh we
// only follow to the bottom if the user is already pinned there — so scrolling up
// to read older lines isn't yanked back down.
function HostLogView({
  data,
  filter,
  source,
}: {
  data?: HostLogs;
  filter: string;
  source: string;
}) {
  const f = filter.trim().toLowerCase();
  const viewport = useRef<HTMLDivElement>(null);
  const blocks = useMemo(() => {
    if (!data) return [];
    return data.logs.map((b) => {
      const text = f
        ? b.text
            .split("\n")
            .filter((ln) => ln.toLowerCase().includes(f))
            .join("\n")
        : b.text;
      return { name: b.name, text };
    });
  }, [data, f]);

  const atBottom = () => {
    const el = viewport.current;
    if (!el) return true;
    // within a small slop of the bottom counts as "pinned"
    return el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  };
  const toBottom = () => {
    const el = viewport.current;
    if (el) el.scrollTop = el.scrollHeight;
  };

  // View-change (source / tail size / filter): always re-pin to the newest line.
  // useLayoutEffect so we jump before paint and avoid a visible flash at the top.
  useLayoutEffect(() => {
    toBottom();
  }, [source, filter, data ? data.source : ""]);

  // Snapshot whether we were pinned BEFORE the new data lands, then follow only
  // if we were. Read at render time so we capture the pre-update scroll position.
  const wasPinned = useRef(true);
  wasPinned.current = atBottom();
  useEffect(() => {
    if (wasPinned.current) toBottom();
  }, [blocks]);

  if (!data) return null;
  return (
    <ScrollArea h={420} viewportRef={viewport}>
      {blocks.map((b) => (
        <div key={b.name} style={{ marginBottom: 12 }}>
          <Text size="xs" c="dimmed" mb={2} style={{ fontFamily: "monospace" }}>
            {b.name}
          </Text>
          <pre
            style={{
              margin: 0,
              fontSize: 11,
              lineHeight: 1.35,
              whiteSpace: "pre-wrap",
              wordBreak: "break-all",
            }}
          >
            {b.text || "(no matching lines)"}
          </pre>
        </div>
      ))}
    </ScrollArea>
  );
}

// guest Windows events: a table (level/time/source/id/message), filtered across
// source + message so "dll" or a service name narrows it.
function GuestEventTable({
  data,
  filter,
}: {
  data?: GuestEventLog;
  filter: string;
}) {
  const f = filter.trim().toLowerCase();
  const rows = useMemo(() => {
    const evs = data?.events ?? [];
    if (!f) return evs;
    return evs.filter(
      (e) =>
        e.source.toLowerCase().includes(f) ||
        (e.message ?? "").toLowerCase().includes(f) ||
        String(e.event_id).includes(f),
    );
  }, [data, f]);
  if (!data) return null;
  return (
    <>
      {data.error ? (
        <Text size="xs" c="red" mb="xs">
          guest event log: {data.error}
        </Text>
      ) : (
        <Text size="xs" c="dimmed" mb="xs">
          {data.log} — {rows.length} entries
          {data.via ? ` (via ${data.via})` : ""}
        </Text>
      )}
      <ScrollArea h={420}>
        <Table stickyHeader fz="xs" striped>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Level</Table.Th>
              <Table.Th>Time</Table.Th>
              <Table.Th>Source</Table.Th>
              <Table.Th>ID</Table.Th>
              <Table.Th>Message</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.map((e) => (
              <Table.Tr key={e.record}>
                <Table.Td>
                  <Badge size="xs" color={LEVEL_COLOR[e.level] ?? "gray"}>
                    {e.level}
                  </Badge>
                </Table.Td>
                <Table.Td style={{ whiteSpace: "nowrap" }}>{e.time}</Table.Td>
                <Table.Td>{e.source}</Table.Td>
                <Table.Td>{e.event_id}</Table.Td>
                <Table.Td style={{ whiteSpace: "pre-wrap" }}>
                  {e.message}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </ScrollArea>
    </>
  );
}
