import { useState } from "react";
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Group,
  Loader,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from "@mantine/core";
import { IconTrash, IconUserPlus, IconUsers } from "@tabler/icons-react";
import { notifications } from "@mantine/notifications";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";

import { del, post } from "../../lib/api";
import { useMe, isAdminRole } from "../../lib/auth";
import { useProjectMembers, type ProjectMember } from "./hooks";

// Delegated researcher onboarding (3-tier RBAC). An admin OF THIS project (proj-<pid>-admin)
// — or a global admin/owner — can add a researcher into the project (assigns proj-<pid> +
// rvmc-users in Authentik, creating the user if new) and optionally make them a co-admin.
// A plain member can view the roster but the controller 403s the add/remove for them.

// "Am I an admin of this project?" — global admin/owner, or member of proj-<pid>-admin.
function useIsProjectAdmin(pid: string): boolean {
  const me = useMe();
  if (!me.data) return false;
  if (isAdminRole(me.data.role)) return true;
  return me.data.groups.includes(`proj-${pid}-admin`);
}

export function MembersTab() {
  const { pid = "" } = useParams();
  const qc = useQueryClient();
  const canManage = useIsProjectAdmin(pid);
  const members = useProjectMembers(pid);

  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [asAdmin, setAsAdmin] = useState(false);

  const refresh = () =>
    qc.invalidateQueries({ queryKey: ["project-members", pid] });

  const add = useMutation({
    mutationFn: () =>
      post(`/api/v1/projects/${pid}/members`, {
        username: username.trim(),
        email: email.trim(),
        as_admin: asAdmin,
      }),
    onSuccess: () => {
      notifications.show({
        color: "teal",
        message: `Onboarded ${email || username} into ${pid}`,
      });
      setEmail("");
      setUsername("");
      setAsAdmin(false);
      refresh();
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  const remove = useMutation({
    mutationFn: (m: ProjectMember) =>
      del(`/api/v1/projects/${pid}/members/${encodeURIComponent(m.username)}`),
    onSuccess: () => {
      notifications.show({ color: "gray", message: "Removed from project" });
      refresh();
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  const rows = members.data?.members ?? [];

  return (
    <Stack>
      {canManage && (
        <Card withBorder>
          <Stack>
            <Group gap="xs">
              <IconUserPlus size={18} />
              <Title order={5}>Onboard a researcher</Title>
            </Group>
            <Text size="sm" c="dimmed">
              Add a researcher to <b>{pid}</b>. They are placed in this
              project's group (and get an OWUI account on first sign-in).
              Identify by email (matches an existing SSO user) and/or username;
              a new user is created if needed. You can only onboard into
              projects you administer.
            </Text>
            <Group align="flex-end">
              <TextInput
                label="Email"
                placeholder="researcher@zkm.de"
                value={email}
                onChange={(e) => setEmail(e.currentTarget.value)}
                style={{ flex: 1 }}
              />
              <TextInput
                label="Username (optional)"
                placeholder="defaults to email local-part"
                value={username}
                onChange={(e) => setUsername(e.currentTarget.value)}
                style={{ flex: 1 }}
              />
              <Tooltip label="Make them a co-admin of this project (can onboard others, change settings) instead of a plain member.">
                <Checkbox
                  label="As project admin"
                  checked={asAdmin}
                  onChange={(e) => setAsAdmin(e.currentTarget.checked)}
                  mb={6}
                />
              </Tooltip>
              <Button
                leftSection={<IconUserPlus size={14} />}
                loading={add.isPending}
                disabled={!email.trim() && !username.trim()}
                onClick={() => add.mutate()}
              >
                Add
              </Button>
            </Group>
          </Stack>
        </Card>
      )}

      <Card withBorder>
        <Group gap="xs" mb="sm">
          <IconUsers size={18} />
          <Title order={6}>Members</Title>
        </Group>
        {members.isLoading ? (
          <Loader size="sm" />
        ) : members.data?.error ? (
          <Alert color="yellow">
            Could not read members from Authentik: {members.data.error}
          </Alert>
        ) : rows.length === 0 ? (
          <Text size="sm" c="dimmed">
            No members yet.
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Username</Table.Th>
                <Table.Th>Email</Table.Th>
                <Table.Th>Role</Table.Th>
                {canManage && <Table.Th />}
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((m) => (
                <Table.Tr key={m.username}>
                  <Table.Td>{m.username || <Text c="dimmed">—</Text>}</Table.Td>
                  <Table.Td>{m.email || <Text c="dimmed">—</Text>}</Table.Td>
                  <Table.Td>
                    {m.admin ? (
                      <Badge color="grape">project admin</Badge>
                    ) : (
                      <Badge color="blue">member</Badge>
                    )}
                  </Table.Td>
                  {canManage && (
                    <Table.Td>
                      <Tooltip label="Remove from this project">
                        <ActionIcon
                          color="red"
                          variant="subtle"
                          loading={remove.isPending}
                          onClick={() => remove.mutate(m)}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Tooltip>
                    </Table.Td>
                  )}
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Card>
    </Stack>
  );
}
