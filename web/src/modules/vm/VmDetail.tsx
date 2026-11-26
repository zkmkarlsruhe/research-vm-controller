import { useEffect, useRef, useState } from "react";
import {
  ActionIcon,
  Badge,
  Button,
  Card,
  Grid,
  Group,
  Loader,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import {
  IconArrowLeft,
  IconCheck,
  IconCode,
  IconExternalLink,
  IconMaximize,
  IconNotes,
  IconPencil,
  IconTrash,
  IconX,
} from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import RFB from "@novnc/novnc";

import { del, get, post } from "../../lib/api";
import { isAdminRole, useMe } from "../../lib/auth";
import { ChatPanel } from "../chat/ChatPanel";
import { ReportBug } from "../bugs/ReportBug"; // === "Report a problem" (research/35 v1) ===
import { WbcToggle } from "../projects/WbcToggle";
import { HardwareCard } from "./HardwareCard";
import { CaptureCard } from "./CaptureCard"; // media capture + streaming
import { LogsCard } from "./LogsCard"; // === log viewer ===
import { PointerPad } from "./PointerPad"; // relative pointer control (Mac OS 9 etc.)
import { CaptureMonitor } from "../network/CaptureMonitor"; // === network monitor (research/31) ===
import { HostOsBadge } from "./HostOsBadge"; // per-guest-OS profile badge
import { AgentBadge } from "./AgentBadge"; // agent heartbeat: ok / slow / unreachable
import { featureEnabled } from "./capabilities"; // capability → UI registry (single source of truth)
import type { Instance, Resolutions, VncInfo } from "../model";

export const STATE_COLOR: Record<string, string> = {
  running: "green",
  "shut off": "gray",
};
export const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

// Power / lifecycle buttons + editor + notes — shared by the main instance view
// and the popped-out control panel so both drive the SAME mutations/queries.
// `compact` drops the editor/notes links the second screen doesn't need.
export function PowerControls({
  iid,
  pid,
  admin,
  compact = false,
}: {
  iid: string;
  pid: string;
  admin: boolean;
  compact?: boolean;
}) {
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ["instance", iid] });
  const power = useMutation({
    mutationFn: (action: string) =>
      post(`/api/v1/instances/${iid}/power`, { action }),
    onSuccess: refresh,
    onError: err,
  });
  // start (or wake) this project's code-server, then open the editor in a new tab
  const editor = useMutation({
    mutationFn: () =>
      post<{ path: string; url?: string }>(
        `/api/v1/projects/${pid}/code/start`,
        {},
      ),
    onSuccess: (r) => window.open(r.url ?? r.path, "_blank"),
    onError: err,
  });
  return (
    <Group gap="xs">
      <Button size="xs" onClick={() => power.mutate("start")}>
        Start
      </Button>
      <Button
        size="xs"
        color="red"
        variant="light"
        onClick={() => power.mutate("stop")}
      >
        Stop
      </Button>
      <Button size="xs" variant="light" onClick={() => power.mutate("restart")}>
        Force restart
      </Button>
      {!compact && (
        <Button
          size="xs"
          variant="light"
          leftSection={<IconCode size={14} />}
          loading={editor.isPending}
          onClick={() => editor.mutate()}
        >
          Open editor
        </Button>
      )}
      {!compact && (
        <Button
          size="xs"
          variant="subtle"
          leftSection={<IconNotes size={14} />}
          component={Link}
          to={`/projects/${pid}/notes`}
        >
          Notes
        </Button>
      )}
      {admin && (
        <Button
          size="xs"
          color="orange"
          variant="light"
          onClick={() => power.mutate("reset")}
        >
          Hard reset
        </Button>
      )}
      {admin && <DestroyButton iid={iid} pid={pid} />}
    </Group>
  );
}

// Inline editable display name. Shows "{name || id}" as the heading with an edit
// pencil; the stable hash id is always kept visible (small <code>) so it stays
// discoverable. Save POSTs /rename and invalidates the ["instance", iid] query.
export function RenameControl({
  iid,
  name,
}: {
  iid: string;
  name: string | null;
}) {
  const qc = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(name ?? "");
  useEffect(() => {
    setDraft(name ?? "");
  }, [name]);
  const rename = useMutation({
    mutationFn: (n: string) =>
      post(`/api/v1/instances/${iid}/rename`, { name: n }),
    onSuccess: () => {
      setEditing(false);
      qc.invalidateQueries({ queryKey: ["instance", iid] });
    },
    onError: err,
  });
  if (editing) {
    return (
      <Group gap={4}>
        <TextInput
          size="xs"
          autoFocus
          value={draft}
          placeholder="friendly name"
          onChange={(e) => setDraft(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") rename.mutate(draft);
            if (e.key === "Escape") setEditing(false);
          }}
        />
        <Tooltip label="Save name">
          <ActionIcon
            variant="subtle"
            color="green"
            loading={rename.isPending}
            onClick={() => rename.mutate(draft)}
          >
            <IconCheck size={16} />
          </ActionIcon>
        </Tooltip>
        <Tooltip label="Cancel">
          <ActionIcon
            variant="subtle"
            color="gray"
            onClick={() => {
              setDraft(name ?? "");
              setEditing(false);
            }}
          >
            <IconX size={16} />
          </ActionIcon>
        </Tooltip>
      </Group>
    );
  }
  return (
    <Group gap={6}>
      <Title order={4}>{name || iid}</Title>
      {name && (
        <Text size="sm" c="dimmed">
          <code>{iid}</code>
        </Text>
      )}
      <Tooltip label="Rename this VM">
        <ActionIcon variant="subtle" size="sm" onClick={() => setEditing(true)}>
          <IconPencil size={14} />
        </ActionIcon>
      </Tooltip>
    </Group>
  );
}

export function VmDetail() {
  const { pid = "", iid = "" } = useParams();
  const me = useMe();
  const admin = isAdminRole(me.data?.role);
  const inst = useQuery({
    queryKey: ["instance", iid],
    queryFn: () => get<Instance>(`/api/v1/instances/${iid}`),
    refetchInterval: 4000,
  });

  // open the controls-only panel on a second monitor; same API/TanStack -> stays live
  const popOut = () =>
    window.open(
      `/instances/${iid}/panel`,
      `vmctl-panel-${iid}`,
      "noopener,width=820,height=1000",
    );

  if (inst.isLoading) return <Loader />;
  const i = inst.data!;

  return (
    <Stack>
      <Group justify="space-between">
        <Group>
          <ActionIcon variant="subtle" component={Link} to={`/projects/${pid}`}>
            <IconArrowLeft />
          </ActionIcon>
          <RenameControl iid={iid} name={i.name ?? null} />
          <Badge color={STATE_COLOR[i.state] ?? "blue"}>{i.state}</Badge>
          <AgentBadge inst={i} />
          <Text size="sm" c="dimmed">
            base {i.base}
          </Text>
          <HostOsBadge inst={i} />
          {/* per-guest-OS module profile */}
        </Group>
        <Group gap="xs">
          <ReportBug variant="prominent" />
          {/* prominent, near the chat/VM view */}
          <Tooltip label="Open the controls in a separate window for a second monitor">
            <Button
              size="xs"
              variant="default"
              leftSection={<IconExternalLink size={14} />}
              onClick={popOut}
            >
              Pop out controls
            </Button>
          </Tooltip>
          <PowerControls iid={iid} pid={pid} admin={admin} />
        </Group>
      </Group>

      {/* Researcher workspace: VM screen left, AI chat right (stacks on small screens).
          Cards below are gated by the capability registry (featureEnabled) so a guest OS
          that can't support a feature simply doesn't mount it. EXCEPTIONS that stay
          unconditional: the VM screen and the PointerPad — both host-side, and the pad is
          the ONLY working mouse for guests like Mac OS 9 (broken noVNC mouse). */}
      <Grid gap="sm" align="stretch">
        <Grid.Col span={{ base: 12, lg: 8 }}>
          <VmScreen
            iid={iid}
            running={i.state === "running"}
            canSetResolution={featureEnabled(i, "resolution")}
          />
        </Grid.Col>
        {featureEnabled(i, "chat") && (
          <Grid.Col span={{ base: 12, lg: 4 }}>
            <ChatPanel pid={pid} iid={iid} />
          </Grid.Col>
        )}
      </Grid>

      {featureEnabled(i, "snapshots") && <Snapshots iid={iid} admin={admin} />}
      {/* PointerPad: always (cap "pointer" === always). Essential for Mac OS 9 — never hide. */}
      {featureEnabled(i, "pointer") && <PointerPad iid={iid} />}
      {featureEnabled(i, "media") && <CaptureCard iid={iid} />}
      {/* media capture + streaming */}
      {featureEnabled(i, "wbc") && <WbcToggle pid={pid} />}
      {featureEnabled(i, "hardware") && (
        <HardwareCard iid={iid} admin={admin} />
      )}
      {featureEnabled(i, "network") && <CaptureMonitor iid={iid} pid={pid} />}
      {/* network monitor (research/31) */}
      {featureEnabled(i, "logs") && (
        <LogsCard iid={iid} sources={i.log_sources} />
      )}
      {/* log viewer (guest tabs self-gate) */}
    </Stack>
  );
}

function DestroyButton({ iid, pid }: { iid: string; pid: string }) {
  const destroy = useMutation({
    mutationFn: () => del(`/api/v1/instances/${iid}`),
    onSuccess: () => {
      window.location.href = `/projects/${pid}`;
    },
    onError: err,
  });
  return (
    <Button
      size="xs"
      color="red"
      onClick={() => destroy.mutate()}
      loading={destroy.isPending}
    >
      Destroy
    </Button>
  );
}

function VmScreen({
  iid,
  running,
  canSetResolution,
}: {
  iid: string;
  running: boolean;
  canSetResolution: boolean;
}) {
  const screen = useRef<HTMLDivElement>(null);
  const container = useRef<HTMLDivElement>(null); // the element we push to fullscreen (monitor 1)
  const liveRef = useRef(false);
  const [nonce, setNonce] = useState(0); // bump to (re)connect: resolution change, drop, tab-resume
  const [live, setLive] = useState(false);
  // Fullscreen API on the screen container: fills monitor 1 with just the VM
  // screen; the popped-out controls window lives on monitor 2.
  const goFullscreen = () => {
    const el = container.current;
    if (!el) return;
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
    else el.requestFullscreen().catch((e) => err(e));
  };
  useEffect(() => {
    if (!running || !screen.current) return;
    let rfb: any,
      cancelled = false,
      retry: any;
    liveRef.current = false;
    setLive(false);
    const reconnect = () => {
      // schedule one reconnect (debounced via nonce)
      if (cancelled) return;
      liveRef.current = false;
      setLive(false);
      clearTimeout(retry);
      retry = setTimeout(() => {
        if (!cancelled) setNonce((n) => n + 1);
      }, 1500);
    };
    get<VncInfo>(`/api/v1/instances/${iid}/vnc`)
      .then((info) => {
        if (cancelled || !screen.current) return;
        // security/47 (C4): always connect through Traefik's auth-gated /websockify router
        // using the server-minted per-session RANDOM token (info.path), never the guessable
        // iid. websockify is loopback-only now, so the old raw-:6080 dev path is gone.
        const proto = location.protocol === "https:" ? "wss" : "ws";
        const wsUrl = `${proto}://${location.host}${info.path}`;
        rfb = new RFB(screen.current, wsUrl, {});
        rfb.scaleViewport = true;
        rfb.resizeSession = false;
        rfb.showDotCursor = true; // research/62: QXL empty-cursor on XP -> dot fallback
        rfb.addEventListener("connect", () => {
          liveRef.current = true;
          setLive(true);
        });
        rfb.addEventListener("disconnect", reconnect); // idle/timeout/FF-throttle drop -> auto-reconnect
      })
      .catch(reconnect);
    // returning to a backgrounded tab: FF suspends the WS — reconnect if it died
    const onVis = () => {
      if (document.visibilityState === "visible" && !liveRef.current)
        setNonce((n) => n + 1);
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      cancelled = true;
      clearTimeout(retry);
      document.removeEventListener("visibilitychange", onVis);
      rfb?.disconnect();
    };
  }, [iid, running, nonce]);
  const key = (keys: string[]) =>
    post(`/api/v1/instances/${iid}/send-key`, { keys }).catch(err);

  return (
    <Card withBorder p={0} bg="dark.9">
      {running ? (
        <>
          {/* container is the fullscreen target; in fullscreen it fills the monitor */}
          <div
            ref={container}
            style={{
              position: "relative",
              width: "100%",
              height: "58vh",
              background: "#000",
            }}
          >
            <div ref={screen} style={{ width: "100%", height: "100%" }} />
            <Tooltip label="Fullscreen the VM screen (use a second monitor for the controls)">
              <ActionIcon
                variant="default"
                size="sm"
                aria-label="fullscreen screen"
                style={{ position: "absolute", top: 8, left: 8 }}
                onClick={goFullscreen}
              >
                <IconMaximize size={16} />
              </ActionIcon>
            </Tooltip>
            {!live && (
              <Group gap={6} style={{ position: "absolute", top: 8, right: 8 }}>
                <Loader size="xs" color="gray" />
                <Text size="xs" c="dimmed">
                  reconnecting…
                </Text>
              </Group>
            )}
          </div>
          <Group gap="xs" p="xs" bg="dark.7">
            <Text size="xs" c="dimmed">
              send key:
            </Text>
            <Button
              size="compact-xs"
              variant="default"
              onClick={() => key(["KEY_ESC"])}
            >
              Esc
            </Button>
            <Button
              size="compact-xs"
              variant="default"
              onClick={() => key(["KEY_ENTER"])}
            >
              Enter
            </Button>
            <Button
              size="compact-xs"
              variant="default"
              onClick={() => key(["KEY_TAB"])}
            >
              Tab
            </Button>
            <Button
              size="compact-xs"
              variant="default"
              onClick={() => key(["KEY_LEFTCTRL", "KEY_LEFTALT", "KEY_DELETE"])}
            >
              Ctrl+Alt+Del
            </Button>
            {/* resolution change runs in-guest via the agent — hidden when the guest OS lacks set_resolution */}
            {canSetResolution && (
              <ResolutionControl
                iid={iid}
                onApplied={() => setNonce((n) => n + 1)}
              />
            )}
          </Group>
        </>
      ) : (
        <Text c="dimmed" p="md">
          VM is not running.
        </Text>
      )}
    </Card>
  );
}

function ResolutionControl({
  iid,
  onApplied,
}: {
  iid: string;
  onApplied: () => void;
}) {
  const res = useQuery({
    queryKey: ["resolutions", iid],
    queryFn: () => get<Resolutions>(`/api/v1/instances/${iid}/resolutions`),
  });
  const [mode, setMode] = useState<string | null>(null);
  const apply = useMutation({
    mutationFn: (m: string) => {
      const [width, height] = m.split("x").map(Number);
      return post(`/api/v1/instances/${iid}/resolution`, { width, height });
    },
    onSuccess: () => {
      notifications.show({
        color: "green",
        message: `Resolution set to ${mode}`,
      });
      onApplied();
      res.refetch();
    },
    onError: err,
  });
  const data = (res.data?.resolutions ?? []).map(([w, h]) => `${w}x${h}`);
  const current = res.data?.current
    ? `${res.data.current[0]}x${res.data.current[1]}`
    : null;
  const sel = mode ?? current;
  return (
    <>
      <Text size="xs" c="dimmed" ml="md">
        resolution:
      </Text>
      <Select
        size="xs"
        w={130}
        placeholder="mode"
        data={data}
        value={sel}
        onChange={setMode}
        searchable
        nothingFoundMessage="no modes"
        disabled={res.isLoading}
      />
      <Button
        size="compact-xs"
        variant="default"
        disabled={!sel}
        loading={apply.isPending}
        onClick={() => sel && apply.mutate(sel)}
      >
        Apply
      </Button>
    </>
  );
}

export function Snapshots({ iid, admin }: { iid: string; admin: boolean }) {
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
    <Card withBorder>
      <Text fw={600} mb="xs">
        Snapshots
      </Text>
      <Group mb="xs">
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
          loading={create.isPending}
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
                {admin && (
                  <ActionIcon
                    size="sm"
                    color="red"
                    variant="subtle"
                    onClick={() => remove.mutate(n)}
                  >
                    <IconTrash size={14} />
                  </ActionIcon>
                )}
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Card>
  );
}
