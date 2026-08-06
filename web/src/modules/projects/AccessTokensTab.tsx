import { useState } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  CopyButton,
  Group,
  Loader,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import {
  IconCopy,
  IconCheck,
  IconKey,
  IconTrash,
  IconRobot,
} from "@tabler/icons-react";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";

import { del, get, post } from "../../lib/api";

// research/46: "Connect a coding agent" — per-user/per-project revocable API tokens that
// authenticate the project-scoped OpenAPI REST API. Mint a token (shown ONCE) and render a
// single, complete, self-contained agent-instruction block (token inlined) that drops
// straight into a coding agent's prompt — base URL, OpenAPI spec URL, auth header, scope
// and ready-to-run curl examples, all in one copy-paste. List/revoke existing tokens.

type TokenRow = {
  id: string;
  pid: string;
  username: string;
  label: string;
  scopes: string[];
  created: string | null;
  last_used: string | null;
};

type MintedToken = TokenRow & { token: string };

// Build the one-shot, copy-paste-able instruction block handed to a coding agent. Everything
// the agent needs is inlined — including the real token — so it works on its own with no
// follow-up lookups.
function buildAgentInstructions(t: MintedToken): string {
  // Public app origin (Traefik routes external API clients at the same host as the SPA).
  const origin = window.location.origin;
  const apiBase = `${origin}/api/v1`;
  const specUrl = `${apiBase}/openapi.external.json`;
  const readOnly = t.scopes.includes("read-only") && !t.scopes.includes("*");

  return `You have programmatic control over the virtual machines in the "${t.pid}" project on
vmctl, via its project-scoped REST API. Authenticate every request with the header:

  Authorization: Bearer ${t.token}

API base URL:     ${apiBase}
OpenAPI spec:     ${specUrl}
Interactive docs: ${origin}/docs
Project:          ${t.pid}
Token scope:      ${readOnly ? "read-only — GET endpoints only" : "full access"}

Fetch the OpenAPI spec above to discover every available operation. It documents the
project-scoped endpoints (VM lifecycle, guest/run, screenshot, capture, plugins,
uploads, logs) and can generate a typed client for any OpenAPI-aware SDK.

Examples:

# List the VMs in this project
curl -s "${apiBase}/instances?project=${t.pid}" \\
  -H "Authorization: Bearer ${t.token}"

# Save a screenshot of an instance (use an id from the list above)
curl -s "${apiBase}/instances/<iid>/screenshot" \\
  -H "Authorization: Bearer ${t.token}" -o shot.png

# Run a command inside the guest (the in-VM agent)
curl -s -X POST "${apiBase}/instances/<iid>/guest/run" \\
  -H "Authorization: Bearer ${t.token}" \\
  -H "Content-Type: application/json" \\
  -d '{"command": "ver", "timeout": 30}'
`;
}

export function AccessTokensTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const [label, setLabel] = useState("");
  const [readOnly, setReadOnly] = useState(false);
  const [minted, setMinted] = useState<MintedToken | null>(null);

  const tokens = useQuery({
    queryKey: ["api-tokens", pid],
    queryFn: () => get<TokenRow[]>(`/api/v1/projects/${pid}/api-tokens`),
  });

  const mint = useMutation({
    mutationFn: () =>
      post<MintedToken>(`/api/v1/projects/${pid}/api-tokens`, {
        label,
        scopes: readOnly ? ["read-only"] : ["*"],
      }),
    onSuccess: (r) => {
      setMinted(r);
      setLabel("");
      setReadOnly(false);
      qc.invalidateQueries({ queryKey: ["api-tokens", pid] });
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  const revoke = useMutation({
    mutationFn: (id: string) => del(`/api/v1/projects/${pid}/api-tokens/${id}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["api-tokens", pid] });
      notifications.show({ color: "gray", message: "Token revoked" });
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  return (
    <Stack>
      <Card withBorder>
        <Stack>
          <Group gap="xs">
            <IconRobot size={18} />
            <Title order={5}>Connect a coding agent</Title>
          </Group>
          <Text size="sm" c="dimmed">
            Mint a revocable API token so your own coding agent (Claude Code,
            Cursor) or any OpenAPI-aware client/script can drive this project's
            VMs via the documented REST API. The token is bound to this project
            and acts with your access — revoke it any time.
          </Text>
          <Group align="flex-end">
            <TextInput
              label="Label"
              placeholder="laptop — claude code"
              value={label}
              onChange={(e) => setLabel(e.currentTarget.value)}
              style={{ flex: 1 }}
            />
            <Tooltip label="A read-only token may call only read (GET) endpoints — no power, snapshots, or guest run/write.">
              <Switch
                label="Read-only"
                checked={readOnly}
                onChange={(e) => setReadOnly(e.currentTarget.checked)}
              />
            </Tooltip>
            <Button
              leftSection={<IconKey size={14} />}
              loading={mint.isPending}
              onClick={() => mint.mutate()}
            >
              Generate token
            </Button>
          </Group>
        </Stack>
      </Card>

      {minted && (
        <Alert
          color="yellow"
          title="Copy this now — the token is shown only once"
          withCloseButton
          onClose={() => setMinted(null)}
        >
          <Stack gap="sm">
            <Text size="sm">
              Paste the block below straight into your coding agent (Claude
              Code, Cursor, …). It is self-contained — the API key, base URL,
              OpenAPI spec and ready-to-run examples are all inlined, so the
              agent can connect with no further setup.
            </Text>

            <Group justify="space-between" align="center">
              <Text size="sm" fw={600}>
                Agent instructions
              </Text>
              <CopyButton value={buildAgentInstructions(minted)}>
                {({ copied, copy }) => (
                  <Button
                    size="compact-sm"
                    color={copied ? "teal" : "blue"}
                    leftSection={
                      copied ? <IconCheck size={14} /> : <IconRobot size={14} />
                    }
                    onClick={copy}
                  >
                    {copied ? "Copied" : "Copy agent instructions"}
                  </Button>
                )}
              </CopyButton>
            </Group>
            <Code
              block
              style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}
            >
              {buildAgentInstructions(minted)}
            </Code>

            <Group gap="xs" wrap="nowrap" align="center">
              <Text size="sm" fw={600} style={{ minWidth: 90 }}>
                Token only
              </Text>
              <Code style={{ wordBreak: "break-all", flex: 1 }}>
                {minted.token}
              </Code>
              <CopyButton value={minted.token}>
                {({ copied, copy }) => (
                  <ActionIcon
                    variant="subtle"
                    color={copied ? "teal" : "blue"}
                    onClick={copy}
                  >
                    {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
                  </ActionIcon>
                )}
              </CopyButton>
            </Group>
          </Stack>
        </Alert>
      )}

      <Card withBorder>
        <Title order={6} mb="sm">
          Existing tokens
        </Title>
        {tokens.isLoading ? (
          <Loader size="sm" />
        ) : (tokens.data?.length ?? 0) === 0 ? (
          <Text size="sm" c="dimmed">
            No tokens yet.
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Label</Table.Th>
                <Table.Th>User</Table.Th>
                <Table.Th>Scope</Table.Th>
                <Table.Th>Created</Table.Th>
                <Table.Th>Last used</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {tokens.data!.map((t) => (
                <Table.Tr key={t.id}>
                  <Table.Td>{t.label || <Text c="dimmed">—</Text>}</Table.Td>
                  <Table.Td>{t.username}</Table.Td>
                  <Table.Td>
                    {t.scopes.includes("read-only") &&
                    !t.scopes.includes("*") ? (
                      <Badge color="gray">read-only</Badge>
                    ) : (
                      <Badge color="blue">full</Badge>
                    )}
                  </Table.Td>
                  <Table.Td>{t.created ?? "—"}</Table.Td>
                  <Table.Td>
                    {t.last_used ?? <Text c="dimmed">never</Text>}
                  </Table.Td>
                  <Table.Td>
                    <Tooltip label="Revoke">
                      <ActionIcon
                        color="red"
                        variant="subtle"
                        loading={revoke.isPending}
                        onClick={() => revoke.mutate(t.id)}
                      >
                        <IconTrash size={16} />
                      </ActionIcon>
                    </Tooltip>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>
    </Stack>
  );
}
