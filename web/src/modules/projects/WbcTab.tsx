import { useEffect, useRef, useState } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  NumberInput,
  Progress,
  ScrollArea,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";

import { AXIOS } from "../../lib/axios";
import { del, post, put } from "../../lib/api";
import {
  WBC_SPEEDS,
  useProject,
  useWbcConfig,
  useWbcSpiderStatus,
  useWbcStatus,
  useWbcToggle,
  useWbcWarcs,
  type WbcConfig,
  type WbcWarc,
} from "./hooks";

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let v = n / 1024,
    i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${u[i]}`;
}

// YYYYMMDD <-> yyyy-mm-dd for the native date input
const toInput = (d: string) =>
  d?.length === 8 ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}` : "";
const fromInput = (s: string) => s.replaceAll("-", "");
const fmtDate = (d: string) => (d?.length === 8 ? toInput(d) : "—");

export function WbcTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const status = useWbcStatus(pid);
  const config = useWbcConfig(pid);
  const warcs = useWbcWarcs(pid);
  const project = useProject(pid);
  const enabled = status.data?.enabled ?? false;
  const spider = useWbcSpiderStatus(pid, enabled);
  const instances = project.data?.instances ?? [];

  const fileRef = useRef<HTMLInputElement>(null);
  const [seedUrl, setSeedUrl] = useState("");
  const [seedDepth, setSeedDepth] = useState<number>(1);

  // local form mirror so date/speed feel snappy; reset when server config loads
  const [form, setForm] = useState<Partial<WbcConfig>>({});
  useEffect(() => {
    if (config.data) setForm({});
  }, [config.dataUpdatedAt]);
  const view = { ...(config.data ?? {}), ...form } as WbcConfig;

  // shared with the top toggle in the VM view / pop-out — same request + invalidation
  const toggle = useWbcToggle(pid, err);

  const saveCfg = useMutation({
    mutationFn: (patch: Partial<WbcConfig>) =>
      put(`/api/v1/projects/${pid}/wbc/config`, patch),
    onSuccess: (c) => {
      qc.setQueryData(["wbc-config", pid], c);
      qc.invalidateQueries({ queryKey: ["wbc", pid] });
      setForm({});
      notifications.show({
        color: "teal",
        message: "Wayback proxy config saved",
      });
    },
    onError: err,
  });

  const upload = useMutation({
    mutationFn: (file: File) => {
      const fd = new FormData();
      fd.append("file", file);
      return AXIOS.post(`/api/v1/projects/${pid}/wbc/warcs`, fd).then(
        (r) => r.data,
      );
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["wbc-warcs", pid] });
      qc.invalidateQueries({ queryKey: ["wbc-config", pid] });
      notifications.show({ color: "green", message: "WARC attached" });
    },
    onError: err,
  });

  const removeWarc = useMutation({
    mutationFn: (wid: string) =>
      del(`/api/v1/projects/${pid}/wbc/warcs/${wid}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["wbc-warcs", pid] }),
    onError: err,
  });

  const reorder = useMutation({
    mutationFn: (order: string[]) =>
      put(`/api/v1/projects/${pid}/wbc/warcs/order`, { order }),
    onSuccess: (list) => qc.setQueryData(["wbc-warcs", pid], list),
    onError: err,
  });

  const runSpider = useMutation({
    mutationFn: (v: { url: string; depth: number; recrawl: boolean }) =>
      post(`/api/v1/projects/${pid}/wbc/spider`, v),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["wbc-spider", pid] });
      notifications.show({ color: "teal", message: "Pre-spider started" });
    },
    onError: err,
  });

  const applyProxy = useMutation({
    mutationFn: (iid: string) =>
      post(`/api/v1/projects/${pid}/instances/${iid}/wbc/proxy/apply`, {}),
    onSuccess: (r: any) =>
      notifications.show({
        color: "teal",
        message: `Guest proxy set → ${r?.proxy ?? "ok"}`,
      }),
    onError: err,
  });

  const clearProxy = useMutation({
    mutationFn: (iid: string) =>
      post(`/api/v1/projects/${pid}/instances/${iid}/wbc/proxy/clear`, {}),
    onSuccess: () =>
      notifications.show({ color: "gray", message: "Guest proxy cleared" }),
    onError: err,
  });

  const installCa = useMutation({
    mutationFn: (iid: string) =>
      post(`/api/v1/projects/${pid}/instances/${iid}/wbc/ca/install`, {}),
    onSuccess: () =>
      notifications.show({
        color: "teal",
        message: "MITM root CA installed in guest (https now trusted)",
      }),
    onError: err,
  });

  const list = warcs.data ?? [];
  const move = (i: number, dir: -1 | 1) => {
    const next = [...list];
    const j = i + dir;
    if (j < 0 || j >= next.length) return;
    [next[i], next[j]] = [next[j], next[i]];
    reorder.mutate(next.map((w) => w.id));
  };

  const dirty = Object.keys(form).length > 0;
  const prog = spider.data?.progress ?? {};
  const running = spider.data?.state === "running";

  return (
    <Stack>
      {/* ── 1) project-wide proxy ON/OFF (parent) ───────────────────── */}
      <Card withBorder>
        <Group justify="space-between" align="flex-start">
          <div style={{ maxWidth: 560 }}>
            <Group gap="sm" align="center">
              <Title order={5}>Wayback proxy — this project</Title>
              {enabled && (
                <Badge
                  color={status.data?.running ? "teal" : "yellow"}
                  variant="light"
                >
                  {status.data?.running ? "running" : "starting…"}
                </Badge>
              )}
              {!enabled && (
                <Badge color="gray" variant="light">
                  off
                </Badge>
              )}
            </Group>
            <Text size="xs" c="dimmed" mt={4}>
              Enabling brings up this project's archived-web proxy (proxy + pywb
              + redis). Once it's running, route a VM's HTTP(S) traffic through
              it (below) so dead / Wayback-only dependencies still load — served
              from this project's WARCs, then its cache, then the live Wayback
              Machine. The same switch is shown at the top of each VM; flipping
              either one changes both.
            </Text>
          </div>
          <Switch
            size="md"
            onLabel="ON"
            offLabel="OFF"
            checked={enabled}
            disabled={status.isLoading || toggle.isPending}
            onChange={(e) => toggle.mutate(e.currentTarget.checked)}
          />
        </Group>
        {enabled && status.data?.proxy && (
          <Text size="xs" c="dimmed" mt="sm">
            guest HTTP(S) proxy address: <Code>{status.data.proxy}</Code> (on
            the libvirt NAT gateway — not the docker network)
          </Text>
        )}
        {enabled && (
          <>
            <Switch
              mt="sm"
              size="sm"
              label="Auto-configure guest proxy on VM start"
              description="Default ON. Turn off to leave guests' proxy settings untouched."
              checked={status.data?.auto_proxy ?? view.auto_proxy ?? true}
              onChange={(e) =>
                saveCfg.mutate({ auto_proxy: e.currentTarget.checked })
              }
            />
            <Switch
              mt="sm"
              size="sm"
              label="HTTPS via trusted MITM CA"
              description={
                "Default ON. Terminates TLS at the proxy with a per-stack root CA the " +
                "guest is made to trust, so https artworks resolve through the archive " +
                "with no cert warning. The CA is installed into the guest on Apply proxy." +
                ((status.data?.https ?? view.https) &&
                status.data?.ca_present === false
                  ? " (CA generates on first start.)"
                  : "")
              }
              checked={status.data?.https ?? view.https ?? true}
              onChange={(e) =>
                saveCfg.mutate({ https: e.currentTarget.checked })
              }
            />
            {status.data?.ca_present && (
              <Text size="xs" c="dimmed" mt={4}>
                Root CA:{" "}
                <a
                  href={`/api/v1/projects/${pid}/wbc/ca.crt`}
                  target="_blank"
                  rel="noreferrer"
                >
                  download ca.crt
                </a>{" "}
                (for manual install on hosts the agent can't reach)
              </Text>
            )}
            {instances.length > 0 && (
              <Stack gap={4} mt="md">
                <Text size="sm" fw={600}>
                  Use it on a VM
                </Text>
                <Text size="xs" c="dimmed">
                  Point a running guest's browser/system proxy at this project's
                  proxy now (needs the in-guest agent). "Auto-configure guest
                  proxy" above does this for you on VM start; use these to apply
                  it immediately or to a VM already running. Apply also installs
                  the MITM CA when HTTPS is on.
                </Text>
                {instances.map((vm) => (
                  <Group key={vm.id} gap="xs">
                    <Badge
                      variant="light"
                      color={vm.state === "running" ? "teal" : "gray"}
                    >
                      {vm.name || vm.id} · {vm.base}
                    </Badge>
                    <Button
                      size="compact-xs"
                      variant="light"
                      disabled={vm.state !== "running"}
                      loading={
                        applyProxy.isPending && applyProxy.variables === vm.id
                      }
                      onClick={() => applyProxy.mutate(vm.id)}
                    >
                      Apply proxy
                    </Button>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      disabled={vm.state !== "running"}
                      loading={
                        installCa.isPending && installCa.variables === vm.id
                      }
                      onClick={() => installCa.mutate(vm.id)}
                    >
                      Install CA
                    </Button>
                    <Button
                      size="compact-xs"
                      variant="subtle"
                      color="gray"
                      disabled={vm.state !== "running"}
                      loading={
                        clearProxy.isPending && clearProxy.variables === vm.id
                      }
                      onClick={() => clearProxy.mutate(vm.id)}
                    >
                      Clear
                    </Button>
                  </Group>
                ))}
              </Stack>
            )}
          </>
        )}
      </Card>

      {/* ── snapshot date + speed + access (questions 2/3) ───────────── */}
      <Card withBorder>
        <Title order={5} mb="sm">
          Snapshot & playback
        </Title>
        <Group align="end" wrap="wrap">
          <TextInput
            type="date"
            label="Target snapshot date"
            description="Which historical date/year to prefer"
            value={toInput(view.target_date ?? "")}
            onChange={(e) =>
              setForm((f) => ({
                ...f,
                target_date: fromInput(e.currentTarget.value),
              }))
            }
          />
          <Select
            label="Speed"
            description="Period-accurate modem throttle"
            data={WBC_SPEEDS as unknown as string[]}
            value={view.speed ?? "56k"}
            onChange={(v) => v && setForm((f) => ({ ...f, speed: v as any }))}
            style={{ width: 130 }}
          />
          <Select
            label="Access"
            description="open = any URL"
            data={["open", "allowlist"]}
            value={view.access_mode ?? "open"}
            onChange={(v) =>
              v && setForm((f) => ({ ...f, access_mode: v as any }))
            }
            style={{ width: 140 }}
          />
          <Switch
            label="Visitor speed selector"
            mt="lg"
            checked={view.speed_user_override ?? true}
            onChange={(e) =>
              setForm((f) => ({
                ...f,
                speed_user_override: e.currentTarget.checked,
              }))
            }
          />
          <Switch
            label="Live Wayback fallback"
            mt="lg"
            checked={view.live_fallback ?? true}
            onChange={(e) =>
              setForm((f) => ({ ...f, live_fallback: e.currentTarget.checked }))
            }
          />
          <Button
            mt="lg"
            disabled={!dirty}
            loading={saveCfg.isPending}
            onClick={() => saveCfg.mutate(form)}
          >
            Save
          </Button>
        </Group>
      </Card>

      {/* ── WARC list + order + upload (questions 1/3) ──────────────── */}
      <Card withBorder>
        <Group justify="space-between" mb="sm">
          <div>
            <Title order={5}>WARC archives</Title>
            <Text size="xs" c="dimmed">
              Tried top-to-bottom (highest priority first). Within a WARC, the
              snapshot nearest the target date wins.
            </Text>
          </div>
          <input
            ref={fileRef}
            type="file"
            accept=".warc,.warc.gz,.arc,.arc.gz"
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
            Attach WARC
          </Button>
        </Group>
        {list.length === 0 ? (
          <Text c="dimmed" size="sm">
            No WARCs attached — the proxy falls back to cache + live Wayback.
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th style={{ width: 70 }}>Order</Table.Th>
                <Table.Th>Name</Table.Th>
                <Table.Th>Size</Table.Th>
                <Table.Th>Captured</Table.Th>
                <Table.Th>Source</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((w: WbcWarc, i: number) => (
                <Table.Tr key={w.id}>
                  <Table.Td>
                    <Group gap={2}>
                      <ActionIcon
                        size="sm"
                        variant="subtle"
                        disabled={i === 0}
                        onClick={() => move(i, -1)}
                      >
                        ↑
                      </ActionIcon>
                      <ActionIcon
                        size="sm"
                        variant="subtle"
                        disabled={i === list.length - 1}
                        onClick={() => move(i, 1)}
                      >
                        ↓
                      </ActionIcon>
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{w.name}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{fmtBytes(w.size)}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{fmtDate(w.captured_date)}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge
                      size="xs"
                      variant="light"
                      color={w.source === "spider" ? "grape" : "blue"}
                    >
                      {w.source}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <ActionIcon
                      color="red"
                      variant="subtle"
                      loading={
                        removeWarc.isPending && removeWarc.variables === w.id
                      }
                      onClick={() => removeWarc.mutate(w.id)}
                    >
                      ✕
                    </ActionIcon>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>

      {/* ── pre-spider (question 4) ─────────────────────────────────── */}
      <Card withBorder>
        <Title order={5} mb={4}>
          Pre-spider a site
        </Title>
        <Text size="xs" c="dimmed" mb="sm">
          Crawl a live or Wayback URL into this project's cache before the
          exhibition opens, so the artwork's deps are captured ahead of time.
        </Text>
        {!enabled ? (
          <Alert color="gray">Enable the Wayback proxy first.</Alert>
        ) : (
          <>
            <Group align="end" wrap="wrap">
              <TextInput
                label="Seed URL"
                placeholder="http://example.com/"
                style={{ flex: 1, minWidth: 280 }}
                value={seedUrl}
                onChange={(e) => setSeedUrl(e.currentTarget.value)}
              />
              <NumberInput
                label="Depth"
                min={0}
                max={10}
                style={{ width: 90 }}
                value={seedDepth}
                onChange={(v) => setSeedDepth(Number(v) || 0)}
              />
              <Tooltip label="Clear the hot cache and re-fetch">
                <Button
                  variant="light"
                  mt="lg"
                  disabled={!seedUrl || running}
                  loading={runSpider.isPending}
                  onClick={() =>
                    runSpider.mutate({
                      url: seedUrl,
                      depth: seedDepth,
                      recrawl: true,
                    })
                  }
                >
                  Re-crawl
                </Button>
              </Tooltip>
              <Button
                mt="lg"
                disabled={!seedUrl || running}
                loading={runSpider.isPending}
                onClick={() =>
                  runSpider.mutate({
                    url: seedUrl,
                    depth: seedDepth,
                    recrawl: false,
                  })
                }
              >
                Start crawl
              </Button>
            </Group>

            {spider.data && (
              <Stack gap={6} mt="md">
                <Group gap="xs">
                  <Badge color={running ? "teal" : "gray"} variant="light">
                    {spider.data.state}
                  </Badge>
                  {prog.total != null && (
                    <Text size="xs" c="dimmed">
                      {prog.fetched ?? 0} / {prog.total} fetched
                      {prog.errors ? `, ${prog.errors} errors` : ""}
                    </Text>
                  )}
                  {spider.data.detail && (
                    <Text size="xs" c="dimmed">
                      (live status needs the proxy's redis reachable)
                    </Text>
                  )}
                </Group>
                {running && prog.total ? (
                  <Progress
                    value={Math.min(
                      100,
                      ((prog.fetched ?? 0) / prog.total) * 100,
                    )}
                  />
                ) : null}
                {prog.current_url && (
                  <Text size="xs" c="dimmed" truncate>
                    ↳ {prog.current_url}
                  </Text>
                )}
                {spider.data.log?.length > 0 && (
                  <ScrollArea h={120}>
                    <Code block>{spider.data.log.join("\n")}</Code>
                  </ScrollArea>
                )}
              </Stack>
            )}
          </>
        )}
      </Card>
    </Stack>
  );
}
