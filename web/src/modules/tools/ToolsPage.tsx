import { useMemo, useRef, useState } from "react";
import {
  ActionIcon,
  Anchor,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Divider,
  Drawer,
  Group,
  Modal,
  RingProgress,
  ScrollArea,
  Select,
  Stack,
  Switch,
  Table,
  TagsInput,
  Text,
  Textarea,
  TextInput,
  Timeline,
  Title,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  IconAlertTriangle,
  IconArrowRight,
  IconExternalLink,
  IconHistory,
  IconInfoCircle,
  IconPencil,
  IconPlus,
  IconShieldCheck,
  IconShieldOff,
  IconTrash,
} from "@tabler/icons-react";

import { AXIOS } from "../../lib/axios";
import { del, get, patch, post } from "../../lib/api";
import { useMe, isAdminRole } from "../../lib/auth";
import {
  OS_TAXONOMY,
  TOOL_CATEGORIES,
  TOOL_CLASSES,
  BROWSER_INTEGRATIONS,
  INSTALL_MODES,
  SCAN_STATUSES,
  ENRICHMENT_STATUSES,
  type FakeCd,
  type Instance,
  type Tool,
  type ToolDetail,
  type ToolCard,
} from "../model";

const KINDS = ["installer", "iso", "driver", "archive"];
const STAGES = ["base", "art"];

function fmtBytes(n: number): string {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let v = n,
    i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v : v.toFixed(1)} ${u[i]}`;
}

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });
const ok = (message: string) => notifications.show({ color: "green", message });

// One screen for the tools/file database: search + filter a table, multiselect →
// bake a fakeCD, then list/inspect/insert/delete built fakeCDs. Admins also get
// add/edit/delete on the catalog itself.
export function ToolsPage() {
  const qc = useQueryClient();
  const me = useMe();
  const admin = isAdminRole(me.data?.role);

  // --- filters (server-side; part of the query key so caching is per-filter) ---
  const [q, setQ] = useState("");
  const [os, setOs] = useState<string | null>(null);
  const [runtime, setRuntime] = useState<string | null>(null);
  const [kind, setKind] = useState<string | null>(null);
  const [stage, setStage] = useState<string | null>(null);

  const params = new URLSearchParams();
  if (q.trim()) params.set("q", q.trim());
  if (os) params.set("os", os);
  if (runtime) params.set("runtime", runtime);
  if (kind) params.set("kind", kind);
  if (stage) params.set("stage", stage);
  const qs = params.toString();

  const tools = useQuery({
    queryKey: ["tools", qs],
    queryFn: () => get<Tool[]>("/api/v1/tools" + (qs ? `?${qs}` : "")),
  });
  const rows = useMemo(() => tools.data ?? [], [tools.data]);

  // runtime options: union of what's in the catalog (cheap, keeps the dropdown live)
  const runtimes = useMemo(
    () => [...new Set((tools.data ?? []).map((t) => t.runtime))].sort(),
    [tools.data],
  );

  // --- multiselect + bake ---
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [cdName, setCdName] = useState("");
  const toggle = (id: string) =>
    setSel((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });
  const haveSel = [...sel].filter(
    (id) => rows.find((r) => r.id === id)?.present,
  );

  const fakecds = useQuery({
    queryKey: ["fakecds"],
    queryFn: () => get<FakeCd[]>("/api/v1/tools/fakecd"),
  });
  const instances = useQuery({
    queryKey: ["instances", "all"],
    queryFn: () => get<Instance[]>("/api/v1/instances"),
  });
  const running = (instances.data ?? []).filter((i) => i.state === "running");

  const buildCd = useMutation({
    mutationFn: () =>
      post<{ iso: string }>("/api/v1/tools/fakecd", {
        name: cdName.trim(),
        tool_ids: [...haveSel],
      }),
    onSuccess: (r) => {
      ok(`Baked ${r.iso}`);
      setSel(new Set());
      setCdName("");
      qc.invalidateQueries({ queryKey: ["fakecds"] });
    },
    onError: err,
  });

  const delTool = useMutation({
    mutationFn: (id: string) =>
      del(`/api/v1/tools/${encodeURIComponent(id)}?remove_file=true`),
    onSuccess: () => {
      ok("Tool deleted");
      qc.invalidateQueries({ queryKey: ["tools"] });
    },
    onError: err,
  });

  // add/edit modal state (null = closed; {} = add; Tool = edit)
  const [editing, setEditing] = useState<Partial<Tool> | null>(null);
  // metadata viewer state (tool id whose provenance drawer is open)
  const [viewing, setViewing] = useState<string | null>(null);

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={3}>Tools / file database</Title>
        {admin && (
          <Button
            leftSection={<IconPlus size={16} />}
            onClick={() => setEditing({})}
          >
            Add tool
          </Button>
        )}
      </Group>

      {/* search + filters */}
      <Card withBorder>
        <Group align="end" wrap="wrap">
          <TextInput
            label="Search"
            placeholder="id / name / notes"
            value={q}
            onChange={(e) => setQ(e.currentTarget.value)}
            style={{ flex: 1, minWidth: 200 }}
          />
          <Select
            label="Guest OS"
            placeholder="any"
            w={150}
            clearable
            searchable
            data={OS_TAXONOMY as unknown as string[]}
            value={os}
            onChange={setOs}
          />
          <Select
            label="Runtime"
            placeholder="any"
            w={140}
            clearable
            searchable
            data={runtimes}
            value={runtime}
            onChange={setRuntime}
          />
          <Select
            label="Kind"
            placeholder="any"
            w={130}
            clearable
            data={KINDS}
            value={kind}
            onChange={setKind}
          />
          <Select
            label="Stage"
            placeholder="any"
            w={110}
            clearable
            data={STAGES}
            value={stage}
            onChange={setStage}
          />
        </Group>
        {os && (
          <Text size="xs" c="dimmed" mt="xs">
            OS filter matches tools compatible with <b>{os}</b> (incl. "any" +
            unclassified).
          </Text>
        )}
      </Card>

      {/* bake fakeCD bar */}
      {admin && (
        <Card withBorder>
          <Group align="end">
            <TextInput
              label="fakeCD name"
              placeholder="winxp-flash"
              value={cdName}
              onChange={(e) => setCdName(e.currentTarget.value)}
              style={{ flex: 1 }}
            />
            <Button
              disabled={!cdName.trim() || haveSel.length === 0}
              loading={buildCd.isPending}
              onClick={() => buildCd.mutate()}
            >
              Bake fakeCD ({haveSel.length})
            </Button>
          </Group>
          <Text size="xs" c="dimmed" mt="xs">
            Select present tools, name a disc, bake → it appears below; insert
            it into a running VM.
          </Text>
        </Card>
      )}

      {/* tools table */}
      <Card withBorder>
        <Table highlightOnHover fz="sm">
          <Table.Thead>
            <Table.Tr>
              <Table.Th />
              <Table.Th>Tool</Table.Th>
              <Table.Th>OS compat</Table.Th>
              <Table.Th>Runtime</Table.Th>
              <Table.Th>Version</Table.Th>
              <Table.Th>Kind</Table.Th>
              <Table.Th>Stage</Table.Th>
              <Table.Th>Size</Table.Th>
              <Table.Th>Status</Table.Th>
              <Table.Th>Source</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {rows.map((t) => (
              <Table.Tr key={t.id}>
                <Table.Td>
                  <Checkbox
                    checked={sel.has(t.id)}
                    disabled={!t.present}
                    onChange={() => toggle(t.id)}
                  />
                </Table.Td>
                <Table.Td>
                  <Anchor fw={500} onClick={() => setViewing(t.id)}>
                    {t.name}
                  </Anchor>
                  <Text size="xs" c="dimmed">
                    {t.id}
                    {t.notes ? ` — ${t.notes}` : ""}
                  </Text>
                </Table.Td>
                <Table.Td>
                  {(t.os_compat?.length ?? 0) === 0 ? (
                    <Badge size="sm" variant="outline" color="gray">
                      unclassified
                    </Badge>
                  ) : (
                    <Group gap={4}>
                      {t.os_compat.map((o) => (
                        <Badge
                          key={o}
                          size="sm"
                          variant="light"
                          color={o === "any" ? "teal" : "indigo"}
                        >
                          {o}
                        </Badge>
                      ))}
                    </Group>
                  )}
                </Table.Td>
                <Table.Td>
                  {t.runtime}
                  {t.variant ? `/${t.variant}` : ""}
                </Table.Td>
                <Table.Td>{t.version}</Table.Td>
                <Table.Td>{t.kind}</Table.Td>
                <Table.Td>
                  <Badge
                    size="sm"
                    variant="light"
                    color={t.stage === "base" ? "blue" : "grape"}
                  >
                    {t.stage}
                  </Badge>
                </Table.Td>
                <Table.Td>{fmtBytes(t.size)}</Table.Td>
                <Table.Td>
                  <Badge size="sm" color={t.present ? "green" : "gray"}>
                    {t.present ? "have" : "want"}
                  </Badge>
                </Table.Td>
                <Table.Td>
                  <Group gap={6} wrap="nowrap">
                    {t.verified ? (
                      <Tooltip
                        label={`verified${t.verified_at ? ` ${t.verified_at}` : ""}`}
                      >
                        <IconShieldCheck
                          size={16}
                          color="var(--mantine-color-green-6)"
                        />
                      </Tooltip>
                    ) : (
                      <Tooltip label="not verified">
                        <IconShieldOff
                          size={16}
                          color="var(--mantine-color-gray-5)"
                        />
                      </Tooltip>
                    )}
                    {(t.source_page || t.download_url || t.source) && (
                      <Anchor
                        href={t.source_page || t.download_url || t.source}
                        target="_blank"
                        rel="noreferrer"
                        title={t.source_page || t.download_url || t.source}
                      >
                        <IconExternalLink size={15} />
                      </Anchor>
                    )}
                  </Group>
                </Table.Td>
                <Table.Td>
                  <Group gap={4} justify="flex-end" wrap="nowrap">
                    <Tooltip label="Metadata & provenance">
                      <ActionIcon
                        variant="subtle"
                        onClick={() => setViewing(t.id)}
                      >
                        <IconInfoCircle size={16} />
                      </ActionIcon>
                    </Tooltip>
                    {admin && (
                      <>
                        <ActionIcon
                          variant="subtle"
                          onClick={() => setEditing(t)}
                        >
                          <IconPencil size={16} />
                        </ActionIcon>
                        <ActionIcon
                          color="red"
                          variant="subtle"
                          loading={
                            delTool.isPending && delTool.variables === t.id
                          }
                          onClick={() => {
                            if (confirm(`Delete tool ${t.id} (and its file)?`))
                              delTool.mutate(t.id);
                          }}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </>
                    )}
                  </Group>
                </Table.Td>
              </Table.Tr>
            ))}
            {rows.length === 0 && (
              <Table.Tr>
                <Table.Td colSpan={11}>
                  <Text c="dimmed">No tools match.</Text>
                </Table.Td>
              </Table.Tr>
            )}
          </Table.Tbody>
        </Table>
      </Card>

      {/* fakeCD list */}
      <FakeCdList
        fakecds={fakecds.data ?? []}
        running={running}
        admin={admin}
        qc={qc}
      />

      {editing && (
        <ToolFormModal
          tool={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            qc.invalidateQueries({ queryKey: ["tools"] });
          }}
        />
      )}

      <ToolMetaDrawer
        toolId={viewing}
        admin={admin}
        onClose={() => setViewing(null)}
        onEdit={(t) => {
          setViewing(null);
          setEditing(t);
        }}
        onNavigate={(id) => setViewing(id)}
      />
    </Stack>
  );
}

// --- metadata viewer: full record + provenance timeline for one tool ---------
function MetaRow({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  if (children === null || children === undefined || children === "")
    return null;
  return (
    <Group gap="sm" align="flex-start" wrap="nowrap">
      <Text size="sm" c="dimmed" w={120} style={{ flexShrink: 0 }}>
        {label}
      </Text>
      <div style={{ minWidth: 0, flex: 1 }}>{children}</div>
    </Group>
  );
}

// The AI "tool card" + completeness meter — the at-a-glance identity callout.
function ToolCardCallout({
  card,
  pct,
  missing,
}: {
  card: ToolCard;
  pct: number;
  missing: string[];
}) {
  return (
    <Card withBorder bg="var(--mantine-color-default-hover)">
      <Group justify="space-between" align="flex-start" wrap="nowrap">
        <Stack gap={4} style={{ minWidth: 0 }}>
          <Text fw={600}>{card.what || "—"}</Text>
          {card.vendor && (
            <Text size="xs" c="dimmed">
              {card.vendor}
            </Text>
          )}
          <Group gap={4} mt={4}>
            {card.integration && (
              <Badge
                size="sm"
                color="orange"
                variant="light"
                style={{ textTransform: "none" }}
              >
                {card.integration}
              </Badge>
            )}
            {card.needs_os.map((o) => (
              <Badge key={o} size="sm" color="indigo" variant="light">
                {o}
              </Badge>
            ))}
            {card.deploy && (
              <Badge
                size="sm"
                color="grape"
                variant="outline"
                style={{ textTransform: "none" }}
              >
                {card.deploy}
              </Badge>
            )}
          </Group>
          {(card.for_extensions.length > 0 || card.runs_content.length > 0) && (
            <Text
              size="xs"
              c="dimmed"
              mt={4}
              style={{ wordBreak: "break-word" }}
            >
              handles {card.for_extensions.join(" ")}
              {card.for_extensions.length && card.runs_content.length
                ? "  ·  "
                : ""}
              {card.runs_content.join(", ")}
            </Text>
          )}
          {card.gotchas.map((g, i) => (
            <Group key={i} gap={4} wrap="nowrap">
              <IconAlertTriangle size={13} color="var(--mantine-color-red-6)" />
              <Text size="xs" c="red">
                {g}
              </Text>
            </Group>
          ))}
        </Stack>
        <Tooltip
          label={
            missing.length
              ? `missing: ${missing.join(", ")}`
              : "all must-have fields filled"
          }
        >
          <RingProgress
            size={62}
            thickness={6}
            roundCaps
            sections={[
              {
                value: pct,
                color: pct >= 100 ? "green" : pct >= 60 ? "yellow" : "red",
              },
            ]}
            label={
              <Text ta="center" size="xs" fw={600}>
                {pct}%
              </Text>
            }
          />
        </Tooltip>
      </Group>
    </Card>
  );
}

function ToolMetaDrawer({
  toolId,
  admin,
  onClose,
  onEdit,
  onNavigate,
}: {
  toolId: string | null;
  admin: boolean;
  onClose: () => void;
  onEdit: (t: Tool) => void;
  onNavigate: (id: string) => void;
}) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const tool = useQuery({
    queryKey: ["tool", toolId],
    queryFn: () =>
      get<ToolDetail>(`/api/v1/tools/${encodeURIComponent(toolId!)}`),
    enabled: !!toolId,
  });
  const t = tool.data;

  const addNote = useMutation({
    mutationFn: () =>
      post(`/api/v1/tools/${encodeURIComponent(toolId!)}/events`, {
        action: "note",
        note: note.trim(),
      }),
    onSuccess: () => {
      ok("Note added");
      setNote("");
      qc.invalidateQueries({ queryKey: ["tool", toolId] });
    },
    onError: err,
  });

  const link = (url?: string) =>
    url ? (
      <Anchor
        href={url}
        target="_blank"
        rel="noreferrer"
        size="sm"
        style={{ wordBreak: "break-all" }}
      >
        {url}
      </Anchor>
    ) : null;
  const chips = (vals: string[] | undefined, color: string) =>
    (vals?.length ?? 0) === 0 ? (
      <Text size="sm" c="dimmed">
        —
      </Text>
    ) : (
      <Group gap={4}>
        {vals!.map((v) => (
          <Badge
            key={v}
            size="sm"
            variant="light"
            color={color}
            style={{ textTransform: "none" }}
          >
            {v}
          </Badge>
        ))}
      </Group>
    );
  const pct = t?.completeness ?? 0;

  return (
    <Drawer
      opened={!!toolId}
      onClose={onClose}
      position="right"
      size="lg"
      title={
        <Group gap="xs">
          <Text fw={600}>{t?.name ?? toolId}</Text>
          {t?.verified ? (
            <Badge color="green" leftSection={<IconShieldCheck size={12} />}>
              verified
            </Badge>
          ) : (
            <Badge color="gray" variant="light">
              unverified
            </Badge>
          )}
          {t?.enrichment_status && (
            <Badge
              variant="light"
              style={{ textTransform: "none" }}
              color={
                {
                  stub: "gray",
                  draft: "yellow",
                  reviewed: "green",
                  published: "blue",
                }[t.enrichment_status] ?? "gray"
              }
            >
              {t.enrichment_status}
            </Badge>
          )}
        </Group>
      }
    >
      {!t ? (
        <Text c="dimmed">Loading…</Text>
      ) : (
        <Stack gap="lg">
          {/* AI tool card + completeness — the at-a-glance identity */}
          <ToolCardCallout
            card={t.tool_card}
            pct={pct}
            missing={t.needs_enrichment}
          />

          <Stack gap={6}>
            <Title order={6}>Identity</Title>
            <MetaRow label="category">
              <Group gap="xs">
                {t.category ? (
                  <Badge
                    variant="light"
                    color="cyan"
                    style={{ textTransform: "none" }}
                  >
                    {t.category}
                  </Badge>
                ) : (
                  <Text size="sm" c="dimmed">
                    —
                  </Text>
                )}
                {t.tool_class && (
                  <Badge
                    variant="outline"
                    color="cyan"
                    style={{ textTransform: "none" }}
                  >
                    {t.tool_class}
                  </Badge>
                )}
              </Group>
            </MetaRow>
            <MetaRow label="vendor">{t.vendor}</MetaRow>
            <MetaRow label="id">
              <Code>{t.id}</Code>
            </MetaRow>
            <MetaRow label="runtime">
              {t.runtime}
              {t.variant ? ` / ${t.variant}` : ""}
            </MetaRow>
            <MetaRow label="version">{t.version}</MetaRow>
            <MetaRow label="kind / stage">
              <Group gap="xs">
                <Badge size="sm" variant="light">
                  {t.kind}
                </Badge>
                <Badge
                  size="sm"
                  variant="light"
                  color={t.stage === "base" ? "blue" : "grape"}
                >
                  {t.stage}
                </Badge>
              </Group>
            </MetaRow>
            <MetaRow label="OS compat">
              <Group gap={4}>
                {(t.os_compat?.length ?? 0) === 0 ? (
                  <Badge size="sm" variant="outline" color="gray">
                    unclassified
                  </Badge>
                ) : (
                  t.os_compat.map((o) => (
                    <Badge
                      key={o}
                      size="sm"
                      variant="light"
                      color={o === "any" ? "teal" : "indigo"}
                    >
                      {o}
                    </Badge>
                  ))
                )}
              </Group>
            </MetaRow>
            <MetaRow label="legacy os">{t.os}</MetaRow>
            <MetaRow label="license">{t.license}</MetaRow>
            <MetaRow label="notes">{t.notes}</MetaRow>
          </Stack>

          <Stack gap={6}>
            <Title order={6}>Handles — what content it runs</Title>
            <MetaRow label="MIME types">
              {chips(t.handles_mime, "violet")}
            </MetaRow>
            <MetaRow label="extensions">{chips(t.handles_ext, "blue")}</MetaRow>
            <MetaRow label="implements">
              {chips(t.implements_spec, "teal")}
            </MetaRow>
            <MetaRow label="description">{t.description_short}</MetaRow>
          </Stack>

          <Stack gap={6}>
            <Title order={6}>Requirements</Title>
            <MetaRow label="browser integration">
              {t.browser_integration ? (
                <Badge
                  variant="light"
                  color="orange"
                  style={{ textTransform: "none" }}
                >
                  {t.browser_integration}
                </Badge>
              ) : null}
            </MetaRow>
            <MetaRow label="needs browser">
              {chips(t.requires_browser, "orange")}
            </MetaRow>
            <MetaRow label="install mode">
              {t.install_mode ? (
                <Badge
                  variant={
                    t.install_mode === "network-bootstrap" ? "filled" : "light"
                  }
                  color={
                    t.install_mode === "network-bootstrap" ? "red" : "gray"
                  }
                  style={{ textTransform: "none" }}
                  leftSection={
                    t.install_mode === "network-bootstrap" ? (
                      <IconAlertTriangle size={12} />
                    ) : undefined
                  }
                >
                  {t.install_mode}
                </Badge>
              ) : null}
            </MetaRow>
          </Stack>

          <Stack gap={6}>
            <Title order={6}>Trust / security</Title>
            <MetaRow label="scan status">
              <Badge
                size="sm"
                style={{ textTransform: "none" }}
                color={
                  { clean: "green", flagged: "red", unscanned: "gray" }[
                    t.scan_status ?? "unscanned"
                  ] ?? "gray"
                }
              >
                {t.scan_status ?? "unscanned"}
              </Badge>
            </MetaRow>
            <MetaRow label="known CVEs">
              {(t.known_cves?.length ?? 0) === 0 ? (
                <Text size="sm" c="dimmed">
                  none recorded
                </Text>
              ) : (
                <Group gap={4}>
                  {t.known_cves!.map((c) => (
                    <Badge
                      key={c}
                      size="sm"
                      color="red"
                      variant="light"
                      style={{ textTransform: "none" }}
                    >
                      {c}
                    </Badge>
                  ))}
                  <Text size="xs" c="red">
                    keep VM offline
                  </Text>
                </Group>
              )}
            </MetaRow>
          </Stack>

          {(t.relations?.length ?? 0) > 0 && (
            <Stack gap={6}>
              <Title order={6}>Relationships</Title>
              {t.relations!.map((r, i) => (
                <Group key={i} gap={6} wrap="nowrap">
                  <Badge
                    size="sm"
                    variant="outline"
                    style={{ textTransform: "none" }}
                  >
                    {r.rel}
                  </Badge>
                  <IconArrowRight size={13} />
                  {r.target_id ? (
                    <Anchor size="sm" onClick={() => onNavigate(r.target_id!)}>
                      {r.target_id}
                    </Anchor>
                  ) : (
                    <Text size="sm">{r.target_name}</Text>
                  )}
                  {r.note ? (
                    <Text size="xs" c="dimmed">
                      — {r.note}
                    </Text>
                  ) : null}
                </Group>
              ))}
            </Stack>
          )}

          <Stack gap={6}>
            <Title order={6}>Provenance — where it came from, by whom</Title>
            <MetaRow label="found by">{t.found_by}</MetaRow>
            <MetaRow label="found via">{t.found_via}</MetaRow>
            <MetaRow label="source page">{link(t.source_page)}</MetaRow>
            <MetaRow label="download">
              {link(t.download_url || t.source)}
            </MetaRow>
            <MetaRow label="catalogued by">
              {t.added_by
                ? `${t.added_by}${t.added_at ? ` · ${t.added_at}` : ""}`
                : null}
            </MetaRow>
          </Stack>

          <Stack gap={6}>
            <Title order={6}>Verification</Title>
            <MetaRow label="status">
              {t.verified ? (
                <Text size="sm" c="green">
                  verified{t.verified_at ? ` · ${t.verified_at}` : ""}
                </Text>
              ) : (
                <Text size="sm" c="dimmed">
                  not verified
                </Text>
              )}
            </MetaRow>
            <MetaRow label="evidence">
              {t.verify_evidence ? (
                <Text
                  size="sm"
                  style={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}
                >
                  {t.verify_evidence}
                </Text>
              ) : null}
            </MetaRow>
            <MetaRow label="sha256">
              {t.sha256 ? (
                <Code style={{ wordBreak: "break-all" }}>{t.sha256}</Code>
              ) : (
                <Text size="sm" c="dimmed">
                  —
                </Text>
              )}
            </MetaRow>
            <MetaRow label="size">{fmtBytes(t.size)}</MetaRow>
            <MetaRow label="path">
              {t.path ? (
                <Code style={{ wordBreak: "break-all" }}>{t.path}</Code>
              ) : null}
            </MetaRow>
            <MetaRow label="on disk">
              {t.present ? "yes" : "no (catalogued only)"}
            </MetaRow>
          </Stack>

          <Divider />
          <Stack gap={8}>
            <Group gap="xs">
              <IconHistory size={16} />
              <Title order={6}>History log</Title>
            </Group>
            {(t.history?.length ?? 0) === 0 ? (
              <Text size="sm" c="dimmed">
                No events logged.
              </Text>
            ) : (
              <ScrollArea.Autosize mah={260}>
                <Timeline
                  active={t.history!.length - 1}
                  bulletSize={14}
                  lineWidth={2}
                >
                  {t.history!.map((ev, i) => (
                    <Timeline.Item
                      key={i}
                      title={
                        <Text size="sm" fw={500}>
                          {ev.action}
                        </Text>
                      }
                    >
                      <Text size="xs" c="dimmed">
                        {ev.ts} · {ev.who}
                      </Text>
                      {ev.note ? <Text size="sm">{ev.note}</Text> : null}
                    </Timeline.Item>
                  ))}
                </Timeline>
              </ScrollArea.Autosize>
            )}
            {admin && (
              <Group align="flex-end" gap="xs" mt="xs">
                <Textarea
                  label="Add a provenance note"
                  placeholder="e.g. re-verified source, relocated mirror…"
                  autosize
                  minRows={1}
                  value={note}
                  onChange={(e) => setNote(e.currentTarget.value)}
                  style={{ flex: 1 }}
                />
                <Button
                  disabled={!note.trim()}
                  loading={addNote.isPending}
                  onClick={() => addNote.mutate()}
                >
                  Log
                </Button>
              </Group>
            )}
          </Stack>

          {admin && (
            <Group justify="flex-end">
              <Button
                variant="light"
                leftSection={<IconPencil size={16} />}
                onClick={() => onEdit(t)}
              >
                Edit metadata
              </Button>
            </Group>
          )}
        </Stack>
      )}
    </Drawer>
  );
}

function FakeCdList({
  fakecds,
  running,
  admin,
  qc,
}: {
  fakecds: FakeCd[];
  running: Instance[];
  admin: boolean;
  qc: ReturnType<typeof useQueryClient>;
}) {
  const [target, setTarget] = useState<Record<string, string | null>>({});

  const insert = useMutation({
    mutationFn: (v: { iid: string; iso: string }) =>
      post(`/api/v1/instances/${v.iid}/cdrom/insert`, { iso: v.iso }),
    onSuccess: (_d, v) => ok(`Inserted ${v.iso} into ${v.iid}`),
    onError: err,
  });
  const remove = useMutation({
    mutationFn: (name: string) =>
      del(`/api/v1/tools/fakecd/${encodeURIComponent(name)}`),
    onSuccess: () => {
      ok("fakeCD deleted");
      qc.invalidateQueries({ queryKey: ["fakecds"] });
    },
    onError: err,
  });

  return (
    <Card withBorder>
      <Title order={5} mb="xs">
        Built fakeCDs
      </Title>
      {fakecds.length === 0 ? (
        <Text c="dimmed">None yet — multiselect tools above and bake one.</Text>
      ) : (
        <Table fz="sm">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>Size</Table.Th>
              <Table.Th>Contents</Table.Th>
              <Table.Th>Built</Table.Th>
              <Table.Th>Insert into VM</Table.Th>
              {admin && <Table.Th />}
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {fakecds.map((fc) => (
              <Table.Tr key={fc.name}>
                <Table.Td>
                  <Text ff="monospace">{fc.name}</Text>
                </Table.Td>
                <Table.Td>{fmtBytes(fc.size)}</Table.Td>
                <Table.Td>
                  {fc.contents.length ? (
                    <Tooltip
                      multiline
                      label={fc.contents
                        .map((c) => `${c.file} (${fmtBytes(c.size)})`)
                        .join("\n")}
                    >
                      <Text size="xs">{fc.contents.length} file(s)</Text>
                    </Tooltip>
                  ) : (
                    <Text size="xs" c="dimmed">
                      —
                    </Text>
                  )}
                </Table.Td>
                <Table.Td>
                  <Text size="xs" c="dimmed">
                    {fc.built_at ?? "—"}
                  </Text>
                </Table.Td>
                <Table.Td>
                  <Group gap="xs" wrap="nowrap">
                    <Select
                      size="xs"
                      w={170}
                      placeholder={
                        running.length ? "running VM" : "no running VM"
                      }
                      data={running.map((i) => ({
                        value: i.id,
                        label: `${i.id} (${i.base})`,
                      }))}
                      value={target[fc.name] ?? null}
                      disabled={!running.length}
                      onChange={(v) =>
                        setTarget((s) => ({ ...s, [fc.name]: v }))
                      }
                    />
                    <Button
                      size="xs"
                      disabled={!target[fc.name]}
                      loading={insert.isPending}
                      onClick={() =>
                        insert.mutate({ iid: target[fc.name]!, iso: fc.name })
                      }
                    >
                      Insert
                    </Button>
                  </Group>
                </Table.Td>
                {admin && (
                  <Table.Td>
                    <ActionIcon
                      color="red"
                      variant="subtle"
                      loading={remove.isPending && remove.variables === fc.name}
                      onClick={() => {
                        if (confirm(`Delete fakeCD ${fc.name}?`))
                          remove.mutate(fc.name);
                      }}
                    >
                      <IconTrash size={16} />
                    </ActionIcon>
                  </Table.Td>
                )}
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Card>
  );
}

// Add (upload + metadata) or edit (metadata only) a tool. An empty/no-id tool is
// the add case (file required); editing an existing tool patches metadata only.
function ToolFormModal({
  tool,
  onClose,
  onSaved,
}: {
  tool: Partial<Tool>;
  onClose: () => void;
  onSaved: () => void;
}) {
  const isEdit = !!tool.id;
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [f, setF] = useState({
    id: tool.id ?? "",
    name: tool.name ?? "",
    os: tool.os ?? "winxp",
    runtime: tool.runtime ?? "",
    version: tool.version ?? "1.0",
    variant: tool.variant ?? "",
    kind: tool.kind ?? "installer",
    stage: tool.stage ?? "art",
    source: tool.source ?? "",
    license: tool.license ?? "",
    notes: tool.notes ?? "",
    os_compat: (tool.os_compat ?? []).join(","),
    source_page: tool.source_page ?? "",
    download_url: tool.download_url ?? "",
    found_by: tool.found_by ?? "",
    found_via: tool.found_via ?? "",
    verify_evidence: tool.verify_evidence ?? "",
    // enrichment first-slice (list fields stored comma-joined, like os_compat)
    category: tool.category ?? "",
    tool_class: tool.tool_class ?? "",
    vendor: tool.vendor ?? "",
    browser_integration: tool.browser_integration ?? "",
    install_mode: tool.install_mode ?? "",
    scan_status: tool.scan_status ?? "unscanned",
    enrichment_status: tool.enrichment_status ?? "stub",
    description_short: tool.description_short ?? "",
    handles_mime: (tool.handles_mime ?? []).join(","),
    handles_ext: (tool.handles_ext ?? []).join(","),
    implements_spec: (tool.implements_spec ?? []).join(","),
    requires_browser: (tool.requires_browser ?? []).join(","),
    known_cves: (tool.known_cves ?? []).join(","),
  });
  const [verified, setVerified] = useState(tool.verified ?? false);
  const set = (k: keyof typeof f) => (v: string) =>
    setF((s) => ({ ...s, [k]: v }));
  const csv = (s: string) =>
    s
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
  // a comma-joined list field <-> TagsInput (string[]) bridge
  const tags = (k: keyof typeof f) => ({
    value: csv(f[k]),
    onChange: (vals: string[]) => setF((s) => ({ ...s, [k]: vals.join(",") })),
  });

  const save = useMutation({
    mutationFn: () => {
      if (isEdit) {
        return patch(`/api/v1/tools/${encodeURIComponent(f.id)}`, {
          name: f.name,
          os: f.os,
          runtime: f.runtime,
          version: f.version,
          variant: f.variant,
          kind: f.kind,
          stage: f.stage,
          source: f.source,
          license: f.license,
          notes: f.notes,
          os_compat: csv(f.os_compat),
          source_page: f.source_page,
          download_url: f.download_url,
          found_by: f.found_by,
          found_via: f.found_via,
          verify_evidence: f.verify_evidence,
          verified,
          category: f.category,
          tool_class: f.tool_class,
          vendor: f.vendor,
          browser_integration: f.browser_integration,
          install_mode: f.install_mode,
          scan_status: f.scan_status,
          enrichment_status: f.enrichment_status,
          description_short: f.description_short,
          handles_mime: csv(f.handles_mime),
          handles_ext: csv(f.handles_ext),
          implements_spec: csv(f.implements_spec),
          requires_browser: csv(f.requires_browser),
          known_cves: csv(f.known_cves),
        });
      }
      const fd = new FormData();
      fd.append("file", file!);
      Object.entries(f).forEach(([k, v]) => fd.append(k, v));
      fd.append("verified", String(verified));
      return AXIOS.post("/api/v1/tools", fd).then((r) => r.data);
    },
    onSuccess: () => {
      ok(isEdit ? "Tool updated" : "Tool added");
      onSaved();
    },
    onError: err,
  });

  const canSave =
    f.id.trim() && f.name.trim() && f.runtime.trim() && (isEdit || file);

  return (
    <Modal
      opened
      onClose={onClose}
      title={isEdit ? `Edit ${tool.id}` : "Add tool"}
      size="lg"
    >
      <Stack>
        {!isEdit && (
          <Group>
            <input
              ref={fileRef}
              type="file"
              style={{ display: "none" }}
              onChange={(e) => setFile(e.currentTarget.files?.[0] ?? null)}
            />
            <Button variant="light" onClick={() => fileRef.current?.click()}>
              Choose file
            </Button>
            <Text size="sm" c={file ? undefined : "dimmed"}>
              {file
                ? `${file.name} (${fmtBytes(file.size)})`
                : "no file selected"}
            </Text>
          </Group>
        )}
        <Group grow>
          <TextInput
            label="id"
            required
            disabled={isEdit}
            value={f.id}
            onChange={(e) => set("id")(e.currentTarget.value)}
          />
          <TextInput
            label="name"
            required
            value={f.name}
            onChange={(e) => set("name")(e.currentTarget.value)}
          />
        </Group>
        <Group grow>
          <TextInput
            label="os (legacy label)"
            value={f.os}
            onChange={(e) => set("os")(e.currentTarget.value)}
          />
          <TextInput
            label="runtime"
            required
            value={f.runtime}
            onChange={(e) => set("runtime")(e.currentTarget.value)}
          />
          <TextInput
            label="version"
            value={f.version}
            onChange={(e) => set("version")(e.currentTarget.value)}
          />
        </Group>
        <Group grow>
          <TextInput
            label="variant"
            value={f.variant}
            onChange={(e) => set("variant")(e.currentTarget.value)}
          />
          <Select
            label="kind"
            data={KINDS}
            value={f.kind}
            onChange={(v) => set("kind")(v ?? "installer")}
          />
          <Select
            label="stage"
            data={STAGES}
            value={f.stage}
            onChange={(v) => set("stage")(v ?? "art")}
          />
        </Group>
        <TextInput
          label="os_compat (comma-separated taxonomy)"
          placeholder="windows-xp,any"
          value={f.os_compat}
          onChange={(e) => set("os_compat")(e.currentTarget.value)}
        />
        <Group grow>
          <TextInput
            label="source (legacy free-form url)"
            value={f.source}
            onChange={(e) => set("source")(e.currentTarget.value)}
          />
          <TextInput
            label="license"
            value={f.license}
            onChange={(e) => set("license")(e.currentTarget.value)}
          />
        </Group>
        <TextInput
          label="notes"
          value={f.notes}
          onChange={(e) => set("notes")(e.currentTarget.value)}
        />

        <Divider
          label="Provenance — where it came from, by whom"
          labelPosition="left"
        />
        <Group grow>
          <TextInput
            label="found by"
            placeholder="person or sourcing agent"
            value={f.found_by}
            onChange={(e) => set("found_by")(e.currentTarget.value)}
          />
          <TextInput
            label="found via"
            placeholder="search query / path"
            value={f.found_via}
            onChange={(e) => set("found_via")(e.currentTarget.value)}
          />
        </Group>
        <TextInput
          label="source page (landing page)"
          placeholder="https://archive.org/details/…"
          value={f.source_page}
          onChange={(e) => set("source_page")(e.currentTarget.value)}
        />
        <TextInput
          label="download url (verified direct file)"
          placeholder="https://archive.org/download/…"
          value={f.download_url}
          onChange={(e) => set("download_url")(e.currentTarget.value)}
        />
        <Switch
          label="verified at source (HTTP 200 + bytes / checksum)"
          checked={verified}
          onChange={(e) => setVerified(e.currentTarget.checked)}
        />
        <Textarea
          label="verification evidence"
          placeholder="curl status, Content-Length, sha256 note…"
          autosize
          minRows={2}
          value={f.verify_evidence}
          onChange={(e) => set("verify_evidence")(e.currentTarget.value)}
        />

        <Divider
          label="Enrichment — classification & what it runs"
          labelPosition="left"
        />
        <Group grow>
          <Select
            label="category"
            searchable
            clearable
            data={TOOL_CATEGORIES as unknown as string[]}
            value={f.category || null}
            onChange={(v) => set("category")(v ?? "")}
          />
          <Select
            label="tool class"
            clearable
            data={TOOL_CLASSES as unknown as string[]}
            value={f.tool_class || null}
            onChange={(v) => set("tool_class")(v ?? "")}
          />
          <TextInput
            label="vendor"
            placeholder="who made it"
            value={f.vendor}
            onChange={(e) => set("vendor")(e.currentTarget.value)}
          />
        </Group>
        <TextInput
          label="description (short, ≤200)"
          value={f.description_short}
          onChange={(e) => set("description_short")(e.currentTarget.value)}
          maxLength={200}
        />
        <Group grow>
          <TagsInput
            label="handles MIME"
            placeholder="model/vrml"
            {...tags("handles_mime")}
          />
          <TagsInput
            label="handles extensions"
            placeholder=".wrl"
            {...tags("handles_ext")}
          />
        </Group>
        <Group grow>
          <TagsInput
            label="implements spec"
            placeholder="VRML97"
            {...tags("implements_spec")}
          />
          <TagsInput
            label="requires browser"
            placeholder="ie6"
            {...tags("requires_browser")}
          />
        </Group>
        <Group grow>
          <Select
            label="browser integration"
            clearable
            data={BROWSER_INTEGRATIONS as unknown as string[]}
            value={f.browser_integration || null}
            onChange={(v) => set("browser_integration")(v ?? "")}
          />
          <Select
            label="install mode"
            clearable
            data={INSTALL_MODES as unknown as string[]}
            value={f.install_mode || null}
            onChange={(v) => set("install_mode")(v ?? "")}
          />
        </Group>
        <Group grow>
          <Select
            label="scan status"
            data={SCAN_STATUSES as unknown as string[]}
            value={f.scan_status}
            onChange={(v) => set("scan_status")(v ?? "unscanned")}
          />
          <Select
            label="enrichment status"
            data={ENRICHMENT_STATUSES as unknown as string[]}
            value={f.enrichment_status}
            onChange={(v) => set("enrichment_status")(v ?? "stub")}
          />
          <TagsInput
            label="known CVEs"
            placeholder="CVE-…"
            {...tags("known_cves")}
          />
        </Group>

        <Group justify="flex-end">
          <Button variant="subtle" onClick={onClose}>
            Cancel
          </Button>
          <Button
            disabled={!canSave}
            loading={save.isPending}
            onClick={() => save.mutate()}
          >
            {isEdit ? "Save" : "Upload + add"}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
