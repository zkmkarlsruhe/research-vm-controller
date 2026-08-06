import { useState } from "react";
import {
  Alert,
  Badge,
  Card,
  Code,
  Divider,
  Group,
  Image,
  Loader,
  ScrollArea,
  Stack,
  Table,
  Text,
  Title,
} from "@mantine/core";
import { IconBug } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";

import { get } from "../../lib/api";
import { isAdminRole, useMe } from "../../lib/auth";
import type { BugReport, BugReportSummary, BugTrailEntry } from "../model";

const KIND_COLOR: Record<string, string> = {
  route: "gray",
  action: "blue",
  api: "teal",
  error: "red",
};

/**
 * Admin "Bug Reports" view (research/35 v1). Lists filed reports (newest first) and
 * shows each report's full bundle: the context, the breadcrumb TRAIL of how the user
 * got there, the chat transcript, the collected client errors, the backend log
 * snapshot (rvmc journal / container / agentbox), and the VM screenshot. Admin-only —
 * the route is gated and the API endpoints require admin too.
 */
export function BugReports() {
  const me = useMe();
  const admin = isAdminRole(me.data?.role);
  const [selected, setSelected] = useState<string | null>(null);

  const list = useQuery({
    queryKey: ["bug-reports"],
    queryFn: () => get<BugReportSummary[]>("/api/v1/bug-reports"),
    enabled: admin,
    refetchInterval: 15_000,
  });

  if (!admin) return <Alert color="red">Admin only.</Alert>;

  return (
    <Stack>
      <Group gap="xs">
        <IconBug size={22} />
        <Title order={4}>Bug Reports</Title>
        <Badge variant="light">{list.data?.length ?? 0}</Badge>
      </Group>
      <Text size="sm" c="dimmed">
        Researcher "Report a problem" submissions — context, the trail of how
        they got there, the chat, client errors, the VM logs, and a screenshot.
      </Text>

      {list.isLoading ? (
        <Loader />
      ) : (list.data?.length ?? 0) === 0 ? (
        <Alert color="gray">No reports filed yet.</Alert>
      ) : (
        <Card withBorder p={0}>
          <Table highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Filed</Table.Th>
                <Table.Th>User</Table.Th>
                <Table.Th>Project / VM</Table.Th>
                <Table.Th>Summary</Table.Th>
                <Table.Th>Signals</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(list.data ?? []).map((r) => (
                <Table.Tr
                  key={r.id}
                  style={{ cursor: "pointer" }}
                  bg={
                    selected === r.id
                      ? "var(--mantine-color-blue-light)"
                      : undefined
                  }
                  onClick={() => setSelected(r.id === selected ? null : r.id)}
                >
                  <Table.Td>
                    <Text size="xs">{r.created_at}</Text>
                    <Text size="xs" c="dimmed">
                      {r.id}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{r.by}</Text>
                    <Badge size="xs" variant="light">
                      {r.role}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{r.project ?? "—"}</Text>
                    {r.instance && <Code>{r.instance}</Code>}
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">
                      {r.title || (
                        <Text span c="dimmed">
                          (no summary)
                        </Text>
                      )}
                    </Text>
                    {r.route && (
                      <Text
                        size="xs"
                        c="dimmed"
                        style={{ fontFamily: "monospace" }}
                      >
                        {r.route}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4}>
                      <Badge size="xs" variant="light" color="gray">
                        {r.trail_len} trail
                      </Badge>
                      {r.chat_len > 0 && (
                        <Badge size="xs" variant="light" color="grape">
                          {r.chat_len} chat
                        </Badge>
                      )}
                      {r.has_screenshot && (
                        <Badge size="xs" variant="light" color="teal">
                          shot
                        </Badge>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}

      {selected && <BugReportDetail rid={selected} />}
    </Stack>
  );
}

function TrailRow({ c }: { c: BugTrailEntry }) {
  const ts = new Date(c.t).toLocaleTimeString();
  return (
    <Group gap={6} wrap="nowrap" align="flex-start">
      <Text
        size="xs"
        c="dimmed"
        style={{ width: 70, flexShrink: 0, fontFamily: "monospace" }}
      >
        {ts}
      </Text>
      <Badge
        size="xs"
        variant="light"
        color={KIND_COLOR[c.kind] ?? "gray"}
        style={{ flexShrink: 0 }}
      >
        {c.kind}
      </Badge>
      <Text
        size="xs"
        style={{ fontFamily: "monospace", wordBreak: "break-all" }}
      >
        {c.label}
      </Text>
    </Group>
  );
}

function LogBlock({ title, text }: { title: string; text: string }) {
  return (
    <div>
      <Text size="xs" fw={500} mb={2} style={{ fontFamily: "monospace" }}>
        {title}
      </Text>
      <Code block style={{ maxHeight: 240, overflow: "auto", fontSize: 11 }}>
        {text || "(empty)"}
      </Code>
    </div>
  );
}

function BugReportDetail({ rid }: { rid: string }) {
  const q = useQuery({
    queryKey: ["bug-report", rid],
    queryFn: () => get<BugReport>(`/api/v1/bug-reports/${rid}`),
  });
  if (q.isLoading) return <Loader />;
  if (q.isError || !q.data)
    return <Alert color="red">Could not load report {rid}.</Alert>;
  const r = q.data;
  const logs = r.backend?.logs ?? {};

  return (
    <Card withBorder>
      <Stack gap="md">
        <Group justify="space-between">
          <Title order={5}>Report {r.id}</Title>
          <Badge variant="light">{r.created_at}</Badge>
        </Group>

        {/* context */}
        <div>
          <Text size="sm" fw={600} mb={4}>
            Context
          </Text>
          <Group gap={6}>
            <Code>user {r.context.user}</Code>
            <Code>role {r.context.role}</Code>
            {r.context.project && <Code>project {r.context.project}</Code>}
            {r.context.instance && <Code>vm {r.context.instance}</Code>}
            <Code>v{r.context.app_version || "?"}</Code>
          </Group>
          <Text size="xs" c="dimmed" mt={4} style={{ fontFamily: "monospace" }}>
            route {r.context.route}
          </Text>
          <Text size="xs" c="dimmed">
            client {r.context.client_ts || "?"} · server {r.context.server_ts}
          </Text>
        </div>

        {r.title && (
          <div>
            <Text size="sm" fw={600}>
              Summary
            </Text>
            <Text size="sm">{r.title}</Text>
          </div>
        )}
        {r.note && (
          <div>
            <Text size="sm" fw={600}>
              What happened
            </Text>
            <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>
              {r.note}
            </Text>
          </div>
        )}

        <Divider />

        {/* the trail */}
        <div>
          <Text size="sm" fw={600} mb={4}>
            Trail — how they got here ({r.trail.length})
          </Text>
          <ScrollArea h={260}>
            <Stack gap={3}>
              {r.trail.length === 0 ? (
                <Text size="xs" c="dimmed">
                  (no trail recorded)
                </Text>
              ) : (
                r.trail.map((c, i) => <TrailRow key={i} c={c} />)
              )}
            </Stack>
          </ScrollArea>
        </div>

        {/* chat transcript */}
        {r.chat.length > 0 && (
          <>
            <Divider />
            <div>
              <Text size="sm" fw={600} mb={4}>
                Chat transcript ({r.chat.length})
              </Text>
              <ScrollArea h={200}>
                <Stack gap={6}>
                  {r.chat.map((m, i) => (
                    <div key={i}>
                      <Badge
                        size="xs"
                        variant="light"
                        color={
                          m.role === "user"
                            ? "blue"
                            : m.role === "assistant"
                              ? "grape"
                              : "gray"
                        }
                      >
                        {m.role}
                      </Badge>
                      <Text size="xs" style={{ whiteSpace: "pre-wrap" }}>
                        {m.content}
                      </Text>
                    </div>
                  ))}
                </Stack>
              </ScrollArea>
            </div>
          </>
        )}

        {/* client errors */}
        {r.client_errors.length > 0 && (
          <>
            <Divider />
            <div>
              <Text size="sm" fw={600} mb={4} c="red">
                Client errors ({r.client_errors.length})
              </Text>
              <Code
                block
                style={{ maxHeight: 180, overflow: "auto", fontSize: 11 }}
              >
                {JSON.stringify(r.client_errors, null, 2)}
              </Code>
            </div>
          </>
        )}

        <Divider />

        {/* backend snapshot */}
        <div>
          <Text size="sm" fw={600} mb={4}>
            Backend snapshot
          </Text>
          {r.backend?.error && (
            <Alert color="red" mb="xs">
              {r.backend.error}
            </Alert>
          )}
          {r.backend?.instance_state && (
            <Code block mb="xs" style={{ fontSize: 11 }}>
              {JSON.stringify(r.backend.instance_state, null, 2)}
            </Code>
          )}
          <Stack gap="sm">
            {Object.entries(logs).map(([source, src]) => (
              <div key={source}>
                <Text size="xs" fw={600} tt="uppercase" c="dimmed">
                  {source}
                </Text>
                {src.error ? (
                  <Text size="xs" c="red">
                    {src.error}
                  </Text>
                ) : (
                  (src.logs ?? []).map((sec, i) => (
                    <LogBlock key={i} title={sec.name} text={sec.text} />
                  ))
                )}
              </div>
            ))}
          </Stack>
        </div>

        {/* screenshot */}
        {r.screenshot && (
          <>
            <Divider />
            <div>
              <Text size="sm" fw={600} mb={4}>
                VM screenshot at report time
              </Text>
              <Image
                src={`/api/v1/bug-reports/${r.id}/screenshot`}
                alt="VM screenshot"
                radius="sm"
                style={{
                  maxWidth: 640,
                  border: "1px solid var(--mantine-color-dark-4)",
                }}
              />
            </div>
          </>
        )}
        {r.backend?.screenshot_error && (
          <Text size="xs" c="dimmed">
            screenshot not captured: {r.backend.screenshot_error}
          </Text>
        )}
      </Stack>
    </Card>
  );
}
