import { useMemo, useState } from "react";
import {
  Accordion,
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Loader,
  ScrollArea,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import {
  IconAlertTriangle,
  IconArchive,
  IconArrowsLeftRight,
  IconChevronRight,
  IconRefresh,
  IconWorld,
} from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { get, post } from "../../lib/api";
import type {
  CaptureConv,
  CaptureHttp,
  CaptureStatus,
  CaptureSummary,
  CaptureTransactions,
  CaptureTxn,
  Packet,
} from "../model";

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

// non-web ports are the "something else" radar; everything else is web traffic
const WEB_PORTS = new Set([80, 443, 8080, 8443]);
// protocols we already surface as http/dns/tls + transport noise — anything else
// in the protocol-hierarchy counts is a flag for a conservator ("FTP? IRC? SMB?").
const KNOWN_PROTOS = new Set([
  "eth",
  "ethertype",
  "llc",
  "stp",
  "ip",
  "ipv6",
  "tcp",
  "udp",
  "tcp.segments",
  "http",
  "dns",
  "tls",
  "ssl",
  "ocsp",
  "data",
  "data-text-lines",
  "arp",
  "icmp",
]);

// ---- per-host roll-up: the conservation view ---------------------------------
// Joins DNS names + TLS SNI + HTTP requests + conversation IPs into one card per
// host, with a verdict: is this dependency still REACHABLE, or DEAD (a candidate
// to archive into the wbc/WARC store)?
type Verdict = "reachable" | "dead" | "unknown";
interface HostCard {
  host: string; // hostname (from DNS/SNI/HTTP host) or bare IP
  ips: string[]; // resolved A-records / conversation peer IPs
  https: boolean; // seen in TLS SNI
  http: CaptureHttp[]; // HTTP requests to this host
  bytes: number; // total conversation bytes attributed to this host
  frames: number;
  verdict: Verdict;
  reasons: string[]; // why we judged it reachable/dead (for the tooltip)
}

const isIp = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);

function rollUp(s: CaptureSummary): HostCard[] {
  const cards = new Map<string, HostCard>();
  const card = (host: string): HostCard => {
    let c = cards.get(host);
    if (!c) {
      c = {
        host,
        ips: [],
        https: false,
        http: [],
        bytes: 0,
        frames: 0,
        verdict: "unknown",
        reasons: [],
      };
      cards.set(host, c);
    }
    return c;
  };
  // DNS: name -> A records (CNAME answers are names, keep as ip-ish links anyway)
  const ipToHost = new Map<string, string>();
  for (const d of s.dns) {
    const c = card(d.name);
    for (const a of d.answers) {
      if (isIp(a)) {
        if (!c.ips.includes(a)) c.ips.push(a);
        ipToHost.set(a, d.name);
      }
    }
  }
  // TLS SNI: https hostnames (the encrypted destinations)
  for (const h of s.tls_sni) card(h).https = true;
  // HTTP: requests grouped under their host
  for (const r of s.http) card(r.host || "(no host)").http.push(r);
  // conversations: attribute bytes to a host via resolved IP, else keep the IP
  for (const conv of s.conversations) {
    const host = ipToHost.get(conv.peer) ?? conv.peer;
    const c = card(host);
    c.bytes += conv.bytes;
    c.frames += conv.frames;
    if (isIp(conv.peer) && !c.ips.includes(conv.peer)) c.ips.push(conv.peer);
  }
  // verdict per host
  for (const c of cards.values()) {
    const codes = c.http
      .map((r) => Number(r.status))
      .filter((n) => !Number.isNaN(n));
    const bad = codes.filter((n) => n >= 400);
    const ok = codes.filter((n) => n >= 200 && n < 400);
    if (bad.length && !ok.length) {
      c.verdict = "dead";
      c.reasons.push(`HTTP ${bad.join(", ")}`);
    } else if (ok.length || c.bytes > 0) {
      c.verdict = "reachable";
      if (ok.length) c.reasons.push(`HTTP ${ok.join(", ")}`);
      if (c.bytes > 0) c.reasons.push(`${fmtBytes(c.bytes)} exchanged`);
    } else if (c.ips.length === 0 && !isIp(c.host)) {
      // resolved nothing AND no traffic — the name didn't even answer
      c.verdict = "dead";
      c.reasons.push("DNS returned no address");
    } else {
      // resolved (or https SNI) but no measurable traffic captured
      c.verdict = "unknown";
      c.reasons.push(
        c.https
          ? "TLS SNI only — encrypted, no app data seen"
          : "resolved but no traffic captured",
      );
    }
  }
  // dead first (the archive candidates), then by bytes
  const rank = { dead: 0, unknown: 1, reachable: 2 } as const;
  return [...cards.values()].sort(
    (a, b) => rank[a.verdict] - rank[b.verdict] || b.bytes - a.bytes,
  );
}

function fmtBytes(n: number): string {
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)} MB`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)} kB`;
  return `${n} B`;
}

const VERDICT_COLOR: Record<Verdict, string> = {
  reachable: "teal",
  dead: "red",
  unknown: "yellow",
};
const VERDICT_LABEL: Record<Verdict, string> = {
  reachable: "reachable",
  dead: "dead — archive candidate",
  unknown: "unclear",
};

// =============================================================================
export function CaptureMonitor({ iid, pid }: { iid: string; pid?: string }) {
  const qc = useQueryClient();
  const [live, setLive] = useState(true);

  const status = useQuery({
    queryKey: ["capture", iid],
    queryFn: () => get<CaptureStatus>(`/api/v1/instances/${iid}/capture`),
    refetchInterval: live ? 3000 : false,
  });
  const capturing = !!status.data?.capturing;

  // the live-updating digest — the core of the conservation view (research/31)
  const summary = useQuery({
    queryKey: ["capture-summary", iid],
    queryFn: () =>
      get<CaptureSummary>(
        `/api/v1/instances/${iid}/capture/summary?max_items=100`,
      ),
    enabled: !!status.data?.pcap,
    // refresh fast while capturing (traffic still arriving), slow when idle
    refetchInterval: live ? (capturing ? 4000 : 15000) : false,
  });

  // properly-bound HTTP transactions (req<->resp via tshark http.request_in) —
  // the devtools-style Requests view. Heavier (headers + body previews) so it
  // refreshes a touch slower than the host roll-up.
  const txns = useQuery({
    queryKey: ["capture-txns", iid],
    queryFn: () =>
      get<CaptureTransactions>(
        `/api/v1/instances/${iid}/capture/transactions?max_items=300`,
      ),
    enabled: !!status.data?.pcap,
    refetchInterval: live ? (capturing ? 5000 : 20000) : false,
  });

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ["capture", iid] });
    qc.invalidateQueries({ queryKey: ["capture-summary", iid] });
    qc.invalidateQueries({ queryKey: ["capture-txns", iid] });
  };
  const startCap = useMutation({
    mutationFn: () => post(`/api/v1/instances/${iid}/capture/start`),
    onSuccess: refresh,
    onError: err,
  });
  const stopCap = useMutation({
    mutationFn: () => post(`/api/v1/instances/${iid}/capture/stop`),
    onSuccess: refresh,
    onError: err,
  });

  const hosts = useMemo(
    () => (summary.data ? rollUp(summary.data) : []),
    [summary.data],
  );
  const deadCount = hosts.filter((h) => h.verdict === "dead").length;
  const anomalies = useMemo(() => anomalyFlags(summary.data), [summary.data]);
  const transactions = txns.data?.transactions ?? [];

  return (
    <Card withBorder>
      <Group justify="space-between" mb="xs">
        <Group gap="xs">
          <Text fw={600}>Network monitor</Text>
          <Badge color={capturing ? "green" : "gray"}>
            {capturing ? "capturing" : "idle"}
          </Badge>
          {status.data?.size_bytes ? (
            <Text size="xs" c="dimmed">
              {fmtBytes(status.data.size_bytes)} pcap
            </Text>
          ) : null}
          {(summary.isFetching || status.isFetching) && live && (
            <Loader size="xs" />
          )}
        </Group>
        <Group gap="xs">
          <Switch
            size="xs"
            label="live"
            checked={live}
            onChange={(e) => setLive(e.currentTarget.checked)}
          />
          <Tooltip label="Refresh now">
            <ActionIcon variant="default" size="sm" onClick={refresh}>
              <IconRefresh size={15} />
            </ActionIcon>
          </Tooltip>
          <Button
            size="xs"
            disabled={capturing}
            onClick={() => startCap.mutate()}
          >
            Start
          </Button>
          <Button
            size="xs"
            color="red"
            variant="light"
            disabled={!capturing}
            onClick={() => stopCap.mutate()}
          >
            Stop
          </Button>
        </Group>
      </Group>

      <Text size="xs" c="dimmed" mb="sm">
        What does this artwork try to reach? Each host below is a dependency —
        the{" "}
        <Text span c="red" fw={600}>
          dead
        </Text>{" "}
        ones are candidates to archive into the wbc proxy.
      </Text>

      <Tabs defaultValue="hosts">
        <Tabs.List>
          <Tabs.Tab value="hosts" leftSection={<IconWorld size={14} />}>
            Hosts{hosts.length ? ` (${hosts.length})` : ""}
            {deadCount > 0 && (
              <Badge ml={6} size="xs" color="red" variant="filled">
                {deadCount} dead
              </Badge>
            )}
          </Tabs.Tab>
          <Tabs.Tab
            value="requests"
            leftSection={<IconArrowsLeftRight size={14} />}
          >
            Requests{transactions.length ? ` (${transactions.length})` : ""}
          </Tabs.Tab>
          <Tabs.Tab
            value="anomalies"
            leftSection={<IconAlertTriangle size={14} />}
          >
            Anomalies{anomalies.length ? ` (${anomalies.length})` : ""}
          </Tabs.Tab>
          <Tabs.Tab value="raw">Raw packets</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="hosts" pt="sm">
          {!status.data?.pcap ? (
            <Text c="dimmed" size="sm">
              No capture yet. Hit Start, then drive the VM.
            </Text>
          ) : hosts.length === 0 ? (
            <Text c="dimmed" size="sm">
              {summary.isLoading ? "Reading capture…" : "No hosts seen yet."}
            </Text>
          ) : (
            <HostList hosts={hosts} pid={pid} />
          )}
        </Tabs.Panel>

        <Tabs.Panel value="requests" pt="sm">
          {!status.data?.pcap ? (
            <Text c="dimmed" size="sm">
              No capture yet. Hit Start, then drive the VM.
            </Text>
          ) : transactions.length === 0 ? (
            <Text c="dimmed" size="sm">
              {txns.isLoading
                ? "Pairing requests…"
                : "No HTTP requests seen yet."}
            </Text>
          ) : (
            <TransactionList txns={transactions} />
          )}
        </Tabs.Panel>

        <Tabs.Panel value="anomalies" pt="sm">
          {anomalies.length === 0 ? (
            <Alert color="teal" variant="light">
              Nothing unusual — all traffic is web (HTTP/DNS/TLS). That is the
              clean, expected shape.
            </Alert>
          ) : (
            <Stack gap="xs">
              {anomalies.map((a, idx) => (
                <Alert
                  key={idx}
                  color={a.color}
                  variant="light"
                  icon={<IconAlertTriangle size={16} />}
                  title={a.title}
                >
                  {a.body}
                </Alert>
              ))}
            </Stack>
          )}
        </Tabs.Panel>

        <Tabs.Panel value="raw" pt="sm">
          <RawPackets iid={iid} capturing={capturing} live={live} />
        </Tabs.Panel>
      </Tabs>
    </Card>
  );
}

// ---- host cards -------------------------------------------------------------
function HostList({ hosts, pid }: { hosts: HostCard[]; pid?: string }) {
  return (
    <Accordion
      variant="separated"
      chevron={<IconChevronRight size={16} />}
      multiple
    >
      {hosts.map((h) => (
        <Accordion.Item key={h.host} value={h.host}>
          <Accordion.Control>
            <Group justify="space-between" wrap="nowrap" pr="sm">
              <Group gap="xs" wrap="nowrap" style={{ minWidth: 0 }}>
                <Badge
                  color={VERDICT_COLOR[h.verdict]}
                  variant="light"
                  size="sm"
                >
                  {VERDICT_LABEL[h.verdict]}
                </Badge>
                <Text fw={600} truncate>
                  {h.host}
                </Text>
                {h.https && (
                  <Badge size="xs" variant="outline" color="gray">
                    https
                  </Badge>
                )}
                {h.http.length > 0 && (
                  <Badge size="xs" variant="outline" color="gray">
                    {h.http.length} req
                  </Badge>
                )}
              </Group>
              <Text size="xs" c="dimmed" style={{ whiteSpace: "nowrap" }}>
                {h.bytes ? fmtBytes(h.bytes) : ""}
              </Text>
            </Group>
          </Accordion.Control>
          <Accordion.Panel>
            <HostDetail h={h} pid={pid} />
          </Accordion.Panel>
        </Accordion.Item>
      ))}
    </Accordion>
  );
}

function HostDetail({ h, pid }: { h: HostCard; pid?: string }) {
  return (
    <Stack gap="xs">
      <Text size="xs" c="dimmed">
        {h.reasons.join(" · ") || "—"}
      </Text>
      {h.ips.length > 0 && (
        <Group gap={4}>
          <Text size="xs" c="dimmed">
            resolves to
          </Text>
          {h.ips.map((ip) => (
            <Code key={ip} fz="xs">
              {ip}
            </Code>
          ))}
        </Group>
      )}
      {h.http.length > 0 && (
        <Table fz="xs" withRowBorders={false}>
          <Table.Tbody>
            {h.http.map((r, i) => (
              <Table.Tr key={i}>
                <Table.Td w={50}>
                  <Code fz="xs">{r.method}</Code>
                </Table.Td>
                <Table.Td
                  style={{
                    maxWidth: 280,
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {r.path}
                </Table.Td>
                <Table.Td w={50}>
                  <StatusBadge status={r.status} />
                </Table.Td>
                <Table.Td c="dimmed">
                  {r.redirect ? `→ ${r.redirect}` : r.type}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
      {pid && !isIp(h.host) && (
        <ArchiveButton
          pid={pid}
          host={h.host}
          https={h.https}
          verdict={h.verdict}
        />
      )}
    </Stack>
  );
}

function StatusBadge({ status }: { status: number | string | null }) {
  if (status == null)
    return (
      <Text span c="dimmed" fz="xs">
        —
      </Text>
    );
  const n = Number(status);
  const color = Number.isNaN(n)
    ? "gray"
    : n >= 400
      ? "red"
      : n >= 300
        ? "yellow"
        : "teal";
  return (
    <Badge size="xs" color={color} variant="light">
      {status}
    </Badge>
  );
}

// ---- devtools-style transactions (req<->resp properly bound) ----------------
// A response is paired to its request server-side via tshark's http.request_in
// (keep-alive/pipelining safe). Each row expands into the real request line +
// headers and the response status/headers + body preview, plus a wbc/archive
// marker when the wayback-cache-proxy served it (X-Wayback-* / X-Archive-*).
function fmtType(ct: string): string {
  if (!ct) return "";
  const t = ct.toLowerCase();
  if (t.includes("html")) return "html";
  if (t.includes("javascript") || t.includes("ecmascript")) return "js";
  if (t.includes("json")) return "json";
  if (t.includes("css")) return "css";
  if (t.startsWith("image/")) return ct.slice(6);
  if (t.startsWith("text/")) return ct.slice(5);
  return ct.split("/").pop() || ct;
}

function TransactionList({ txns }: { txns: CaptureTxn[] }) {
  return (
    <ScrollArea.Autosize mah={460}>
      <Accordion
        variant="separated"
        chevron={<IconChevronRight size={16} />}
        multiple
        styles={{
          control: { padding: "6px 10px" },
          content: { padding: "0 10px 10px" },
        }}
      >
        {txns.map((t, i) => (
          <TxnRow key={`${String(t.request.frame)}-${i}`} t={t} />
        ))}
      </Accordion>
    </ScrollArea.Autosize>
  );
}

function TxnRow({ t }: { t: CaptureTxn }) {
  const { request: req, response: resp } = t;
  const size = resp?.length ?? resp?.body_preview?.bytes ?? null;
  const ms = t.timing.elapsed_ms;
  return (
    <Accordion.Item value={`${String(req.frame)}`}>
      <Accordion.Control>
        <Group gap="xs" wrap="nowrap" style={{ minWidth: 0 }}>
          <Code fz="xs" style={{ flexShrink: 0 }}>
            {req.method}
          </Code>
          <StatusBadge status={resp?.status ?? null} />
          <Text fz="xs" truncate style={{ flex: 1, minWidth: 0 }}>
            <Text span c="dimmed">
              {req.host}
            </Text>
            {req.path}
          </Text>
          {t.archived && (
            <Tooltip label={archiveTip(t)}>
              <Badge
                size="xs"
                color="grape"
                variant="light"
                leftSection={<IconArchive size={10} />}
              >
                wbc
              </Badge>
            </Tooltip>
          )}
          {resp?.content_type && (
            <Badge
              size="xs"
              variant="outline"
              color="gray"
              style={{ flexShrink: 0 }}
            >
              {fmtType(resp.content_type)}
            </Badge>
          )}
          <Text
            fz="xs"
            c="dimmed"
            style={{ flexShrink: 0, whiteSpace: "nowrap" }}
          >
            {size != null ? fmtBytes(size) : "—"}
            {ms != null ? ` · ${ms} ms` : ""}
          </Text>
        </Group>
      </Accordion.Control>
      <Accordion.Panel>
        <TxnDetail t={t} />
      </Accordion.Panel>
    </Accordion.Item>
  );
}

function archiveTip(t: CaptureTxn): string {
  const a = t.response?.archived;
  if (!a) return "served from the wbc archive";
  const bits = [];
  if (a.timestamp) bits.push(`snapshot ${a.timestamp}`);
  if (a.url) bits.push(a.url);
  if (a.cache) bits.push(a.cache);
  return `served from archive — ${bits.join(" · ")}`;
}

function HeaderTable({ headers }: { headers: string[] }) {
  if (!headers.length)
    return (
      <Text fz="xs" c="dimmed">
        — no headers captured —
      </Text>
    );
  return (
    <Table fz="xs" withRowBorders={false} verticalSpacing={1}>
      <Table.Tbody>
        {headers.map((h, i) => {
          const idx = h.indexOf(":");
          const name = idx > 0 ? h.slice(0, idx) : h;
          const val = idx > 0 ? h.slice(idx + 1).trim() : "";
          return (
            <Table.Tr key={i}>
              <Table.Td
                style={{ verticalAlign: "top", whiteSpace: "nowrap", width: 1 }}
              >
                <Text span fw={600} c="dimmed" fz="xs">
                  {name}
                </Text>
              </Table.Td>
              <Table.Td style={{ wordBreak: "break-all" }}>{val}</Table.Td>
            </Table.Tr>
          );
        })}
      </Table.Tbody>
    </Table>
  );
}

function TxnDetail({ t }: { t: CaptureTxn }) {
  const { request: req, response: resp } = t;
  const body = resp?.body_preview;
  return (
    <Stack gap="sm">
      {t.archived && resp?.archived && (
        <Alert
          color="grape"
          variant="light"
          icon={<IconArchive size={15} />}
          py={6}
        >
          <Text fz="xs">
            Served from the wbc archive
            {resp.archived.timestamp
              ? ` — snapshot ${resp.archived.timestamp}`
              : ""}
            {resp.archived.url ? (
              <>
                {" "}
                · <Code fz="xs">{resp.archived.url}</Code>
              </>
            ) : null}
          </Text>
        </Alert>
      )}

      <div>
        <Group gap="xs" mb={4}>
          <Badge size="xs" variant="filled" color="blue">
            request
          </Badge>
          <Code fz="xs">
            {req.method} {req.url}
          </Code>
          <Text span fz="xs" c="dimmed">
            frame #{String(req.frame)}
          </Text>
        </Group>
        <HeaderTable headers={req.headers} />
      </div>

      <div>
        <Group gap="xs" mb={4}>
          <Badge size="xs" variant="filled" color={resp ? "teal" : "gray"}>
            response
          </Badge>
          {resp ? (
            <>
              <StatusBadge status={resp.status} />
              {resp.reason && (
                <Text span fz="xs" c="dimmed">
                  {resp.reason}
                </Text>
              )}
              {resp.location && <Code fz="xs">→ {resp.location}</Code>}
              <Text span fz="xs" c="dimmed">
                frame #{String(resp.frame)}
              </Text>
            </>
          ) : (
            <Text span fz="xs" c="dimmed">
              no response captured (timed out, or capture ended mid-flight)
            </Text>
          )}
        </Group>
        {resp && <HeaderTable headers={resp.headers} />}
      </div>

      {body && (
        <div>
          <Text fz="xs" c="dimmed" mb={2}>
            body — {fmtBytes(body.bytes)}
            {body.truncated ? " (preview truncated)" : ""}
          </Text>
          {body.binary || body.text == null ? (
            <Text fz="xs" c="dimmed" fs="italic">
              binary body ({fmtBytes(body.bytes)}) — not shown
            </Text>
          ) : (
            <ScrollArea.Autosize mah={220}>
              <Code
                block
                fz="xs"
                style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}
              >
                {body.text}
              </Code>
            </ScrollArea.Autosize>
          )}
        </div>
      )}
    </Stack>
  );
}

// one-click: pre-crawl this host into the project's wbc archive (research/24 §5.2)
function ArchiveButton({
  pid,
  host,
  https,
  verdict,
}: {
  pid: string;
  host: string;
  https: boolean;
  verdict: Verdict;
}) {
  const seed = `${https ? "https" : "http"}://${host}/`;
  const spider = useMutation({
    mutationFn: () =>
      post(`/api/v1/projects/${pid}/wbc/spider`, { url: seed, depth: 1 }),
    onSuccess: () =>
      notifications.show({
        color: "teal",
        message: `Archiving ${seed} into the wbc cache`,
      }),
    onError: err,
  });
  return (
    <Group justify="flex-end">
      <Tooltip label={`Pre-crawl ${seed} into this project's wbc archive`}>
        <Button
          size="compact-xs"
          variant={verdict === "dead" ? "filled" : "light"}
          color={verdict === "dead" ? "red" : "blue"}
          leftSection={<IconArchive size={13} />}
          loading={spider.isPending}
          onClick={() => spider.mutate()}
        >
          Archive into wbc
        </Button>
      </Tooltip>
    </Group>
  );
}

// ---- anomaly flags ----------------------------------------------------------
interface Flag {
  title: string;
  body: string;
  color: string;
}
function anomalyFlags(s?: CaptureSummary): Flag[] {
  if (!s) return [];
  const flags: Flag[] = [];
  // non-web peers (the "something else" — IRC, FTP, game masters, raw TCP)
  const nonWeb = s.other.filter((c: CaptureConv) => !WEB_PORTS.has(c.port));
  for (const c of nonWeb) {
    flags.push({
      color: "orange",
      title: `Non-web peer ${c.peer}:${c.port}`,
      body: `${fmtBytes(c.bytes)} / ${c.frames} frames on a non-web port — a legacy protocol (FTP/IRC/SMB/game/raw TCP). Drill in: tcp.port==${c.port}`,
    });
  }
  // unexpected protocols in the hierarchy
  for (const [proto, frames] of Object.entries(s.counts)) {
    if (
      proto.endsWith("_requests") ||
      proto.endsWith("_names") ||
      proto.endsWith("_hosts")
    )
      continue;
    if (!KNOWN_PROTOS.has(proto) && frames > 0) {
      flags.push({
        color: "orange",
        title: `Protocol "${proto}" (${frames} frames)`,
        body: `Not plain web traffic — search the raw view for "${proto}" to see what it carries.`,
      });
    }
  }
  // dead HTTP dependencies — the conservation flag
  const dead = s.http.filter((r) => Number(r.status) >= 400);
  if (dead.length) {
    flags.push({
      color: "red",
      title: `${dead.length} dead HTTP request${dead.length > 1 ? "s" : ""}`,
      body: dead
        .map((r) => `${r.host}${r.path} → ${r.status}`)
        .slice(0, 8)
        .join("  ·  "),
    });
  }
  return flags;
}

// ---- raw packet drill-down (existing capture_recent / capture_search) -------
function RawPackets({
  iid,
  capturing,
  live,
}: {
  iid: string;
  capturing: boolean;
  live: boolean;
}) {
  const [filter, setFilter] = useState("");
  const recent = useQuery({
    queryKey: ["capture-recent", iid],
    queryFn: () =>
      get<Packet[]>(`/api/v1/instances/${iid}/capture/recent?count=200`),
    enabled: capturing,
    refetchInterval: live && capturing ? 3000 : false,
  });
  const search = useQuery({
    queryKey: ["capture-search", iid, filter],
    queryFn: () =>
      get<Packet[]>(
        `/api/v1/instances/${iid}/capture/search?filter=${encodeURIComponent(filter)}&count=300`,
      ),
    enabled: false,
  });
  const rows = search.data ?? recent.data ?? [];
  return (
    <Stack gap="xs">
      <Group>
        <TextInput
          size="xs"
          placeholder="tshark filter: http | dns | tls.handshake | ip.addr==1.2.3.4 | tcp.port==6667"
          value={filter}
          onChange={(e) => setFilter(e.currentTarget.value)}
          style={{ flex: 1 }}
          onKeyDown={(e) => {
            if (e.key === "Enter" && filter.trim()) search.refetch();
          }}
        />
        <Button
          size="xs"
          disabled={!filter.trim()}
          onClick={() => search.refetch()}
        >
          Search
        </Button>
        {search.data && (
          <Button size="xs" variant="subtle" onClick={() => setFilter("")}>
            Clear
          </Button>
        )}
      </Group>
      <ScrollArea h={320}>
        <Table stickyHeader fz="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>#</Table.Th>
              <Table.Th>Time</Table.Th>
              <Table.Th>Src</Table.Th>
              <Table.Th>Dst</Table.Th>
              <Table.Th>Proto</Table.Th>
              <Table.Th>Len</Table.Th>
              <Table.Th>Info</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.map((p, idx) => (
              <Table.Tr key={idx}>
                <Table.Td>{p.no}</Table.Td>
                <Table.Td>{p.time}</Table.Td>
                <Table.Td>{p.src}</Table.Td>
                <Table.Td>{p.dst}</Table.Td>
                <Table.Td>{p.proto}</Table.Td>
                <Table.Td>{p.len}</Table.Td>
                <Table.Td>{p.info}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </ScrollArea>
    </Stack>
  );
}
