import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Loader,
  Stack,
  Table,
  Text,
  Title,
  Tooltip,
} from "@mantine/core";
import { IconPackage, IconPackages } from "@tabler/icons-react";
import { useParams } from "react-router-dom";

import {
  helpersComplete,
  useHelperAdd,
  useHelperRemove,
  useHelperResolveAll,
  useHelpers,
  useHelperSuggestions,
  type HelperSuggestionRow,
} from "./hooks";

// The analysis' suggested runtimes, each with its best tools-library candidate
// and a stock/remove action. Shared between the Helpers tab (full page) and the
// start flow's "Helpers" step (compact) — one implementation, no drift.
export function HelperSuggestionsPanel({
  pid,
  compact = false,
}: {
  pid: string;
  compact?: boolean;
}) {
  const suggestions = useHelperSuggestions(pid);
  const resolveAll = useHelperResolveAll(pid);
  const add = useHelperAdd(pid);
  const remove = useHelperRemove(pid);

  if (suggestions.isLoading) return <Loader size="sm" />;
  const s = suggestions.data;
  if (!s || s.tools.length === 0)
    return (
      <Text c="dimmed" size="sm">
        No runtime suggestions{s?.base_os ? "" : " — run the analysis first"}.
      </Text>
    );

  const open = s.tools.filter(
    (t) => t.candidates.length > 0 && t.resolved.length === 0,
  );

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          Suggested for <b>{s.base_os || "unknown base OS"}</b> — copied onto
          the drive so the artwork travels with its runtimes (and rides the
          data-link CD into the guest).
        </Text>
        <Button
          size="xs"
          leftSection={<IconPackages size={14} />}
          loading={resolveAll.isPending}
          disabled={open.length === 0}
          onClick={() => resolveAll.mutate()}
        >
          Stock all suggested
        </Button>
      </Group>

      {s.tools.map((row) => (
        <SuggestionRow
          key={row.suggested}
          row={row}
          compact={compact}
          onAdd={(id) => add.mutate(id)}
          onRemove={(id) => remove.mutate(id)}
          busy={add.isPending || remove.isPending || resolveAll.isPending}
        />
      ))}
    </Stack>
  );
}

function SuggestionRow({
  row,
  compact,
  onAdd,
  onRemove,
  busy,
}: {
  row: HelperSuggestionRow;
  compact: boolean;
  onAdd: (toolId: string) => void;
  onRemove: (toolId: string) => void;
  busy: boolean;
}) {
  const resolved = new Set(row.resolved);
  // in the compact (start-flow) view only the best candidate is offered;
  // the full tab lists every match so the conservator can pick a variant.
  const shown = compact ? row.candidates.slice(0, 1) : row.candidates;

  return (
    <Card withBorder padding="xs">
      <Group justify="space-between" align="flex-start">
        <Group gap="xs">
          <IconPackage size={16} style={{ opacity: 0.6 }} />
          <Text fw={600} size="sm">
            {row.suggested}
          </Text>
          {row.candidates.length === 0 ? (
            <Badge size="xs" color="gray" variant="light">
              no candidate in the library
            </Badge>
          ) : resolved.size > 0 ? (
            <Badge size="xs" color="teal">
              stocked
            </Badge>
          ) : (
            <Badge size="xs" color="orange" variant="light">
              unresolved
            </Badge>
          )}
        </Group>
      </Group>
      {shown.length > 0 && (
        <Stack gap={4} mt="xs">
          {shown.map((c) => (
            <Group key={c.id} justify="space-between" wrap="nowrap">
              <Tooltip
                label={c.card.what || c.id}
                multiline
                maw={360}
                disabled={!c.card.what}
              >
                <Text size="sm">
                  {c.name}{" "}
                  {c.version && (
                    <Text span c="dimmed" size="xs">
                      v{c.version}
                    </Text>
                  )}{" "}
                  {c.variant && (
                    <Text span c="dimmed" size="xs">
                      ({c.variant})
                    </Text>
                  )}
                </Text>
              </Tooltip>
              {resolved.has(c.id) ? (
                <Button
                  size="compact-xs"
                  variant="subtle"
                  color="red"
                  disabled={busy}
                  onClick={() => onRemove(c.id)}
                >
                  Remove
                </Button>
              ) : (
                <Button
                  size="compact-xs"
                  variant="light"
                  disabled={busy}
                  onClick={() => onAdd(c.id)}
                >
                  Add to drive
                </Button>
              )}
            </Group>
          ))}
        </Stack>
      )}
    </Card>
  );
}

// Full-page Helpers tab: the suggestions/resolve UI plus what's on the drive.
export function HelpersTab() {
  const { pid = "" } = useParams();
  const helpers = useHelpers(pid);
  const suggestions = useHelperSuggestions(pid);
  const remove = useHelperRemove(pid);

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={4}>Helpers — the artwork's runtimes</Title>
        {suggestions.data &&
          helpersComplete(suggestions.data) &&
          suggestions.data.tools.length > 0 && (
            <Badge color="teal" variant="light">
              all suggestions stocked
            </Badge>
          )}
      </Group>
      <Text size="sm" c="dimmed">
        Legacy runtimes/tools THIS artwork needs, resolved from the tools
        library into the drive's <Code>helpers/</Code> — self-contained and
        portable (the receiving institute gets the abandonware with its
        provenance trail).
      </Text>

      <Card withBorder>
        <Text fw={600} mb="xs">
          Suggested by the analysis
        </Text>
        <HelperSuggestionsPanel pid={pid} />
      </Card>

      <Card withBorder>
        <Text fw={600} mb="xs">
          On the drive
        </Text>
        {helpers.isLoading ? (
          <Loader size="sm" />
        ) : (helpers.data ?? []).length === 0 ? (
          <Text c="dimmed" size="sm">
            No helpers stocked yet.
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Tool</Table.Th>
                <Table.Th>Files</Table.Th>
                <Table.Th>Source</Table.Th>
                <Table.Th>SHA-256</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {helpers.data!.map((h) => (
                <Table.Tr key={h.id}>
                  <Table.Td>
                    <Group gap="xs">
                      {h.id}
                      {!h.present && (
                        <Badge size="xs" color="red" variant="light">
                          file missing
                        </Badge>
                      )}
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    {h.files.length
                      ? h.files.map((f) => (
                          <Code key={f} mr={4}>
                            {f}
                          </Code>
                        ))
                      : "—"}
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">{h.source}</Text>
                  </Table.Td>
                  <Table.Td>
                    {h.sha256 ? (
                      <Tooltip label={h.sha256}>
                        <Text size="xs" ff="monospace">
                          {h.sha256.slice(0, 12)}…
                        </Text>
                      </Tooltip>
                    ) : (
                      "—"
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Group justify="flex-end">
                      <ActionIcon
                        color="red"
                        variant="subtle"
                        loading={remove.isPending && remove.variables === h.id}
                        onClick={() => remove.mutate(h.id)}
                      >
                        ✕
                      </ActionIcon>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>

      {(helpers.data ?? []).length > 0 && (
        <Alert color="blue" variant="light">
          Helpers ride the data-link CD into the guest automatically —
          rebuild/attach the CD (Data-link tab) after stocking and they appear
          under <Code>helpers/</Code> on the disc.
        </Alert>
      )}
    </Stack>
  );
}
