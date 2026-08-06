import { useState } from "react";
import {
  Button,
  Card,
  Group,
  Loader,
  Modal,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { IconDeviceFloppy, IconRestore } from "@tabler/icons-react";
import { useParams } from "react-router-dom";

import {
  useSavepointCreate,
  useSavepointRestore,
  useSavepoints,
  type Savepoint,
} from "./hooks";

// Git save-points over the drive workspace (plugin/notes/analysis/drive.yaml).
// "I think that's it" → one commit; restore only touches workspace FILES.
export function SavepointsTab() {
  const { pid = "" } = useParams();
  const savepoints = useSavepoints(pid);
  const create = useSavepointCreate(pid);
  const restore = useSavepointRestore(pid);

  const [label, setLabel] = useState("");
  const [confirm, setConfirm] = useState<Savepoint | null>(null);

  return (
    <Stack>
      <Title order={4}>Save-points</Title>
      <Text size="sm" c="dimmed">
        One commit of the workspace — plugin, notes, analysis, drive.yaml. The
        current VM snapshot ids are recorded alongside, but VM state stays a
        separate, explicit action.
      </Text>

      <Card withBorder>
        <Group align="end">
          <TextInput
            label="Label"
            placeholder="e.g. runbook step 3 verified"
            value={label}
            onChange={(e) => setLabel(e.currentTarget.value)}
            style={{ flex: 1, minWidth: 240 }}
          />
          <Button
            leftSection={<IconDeviceFloppy size={16} />}
            loading={create.isPending}
            onClick={() =>
              create.mutate(label, { onSuccess: () => setLabel("") })
            }
          >
            Save point
          </Button>
        </Group>
      </Card>

      {savepoints.isLoading ? (
        <Loader />
      ) : (savepoints.data ?? []).length === 0 ? (
        <Card withBorder>
          <Text c="dimmed">No save-points yet.</Text>
        </Card>
      ) : (
        <Card withBorder>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Label</Table.Th>
                <Table.Th>Commit</Table.Th>
                <Table.Th>When</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {savepoints.data!.map((sp) => (
                <Table.Tr key={sp.commit}>
                  <Table.Td>{sp.label}</Table.Td>
                  <Table.Td>
                    <Text size="xs" ff="monospace">
                      {sp.commit.slice(0, 9)}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs">
                      {sp.at.replace("T", " ").slice(0, 19)}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Group justify="flex-end">
                      <Button
                        size="compact-xs"
                        variant="light"
                        leftSection={<IconRestore size={12} />}
                        onClick={() => setConfirm(sp)}
                      >
                        Restore
                      </Button>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}

      <Modal
        opened={confirm !== null}
        onClose={() => setConfirm(null)}
        title={`Restore save-point ${confirm?.commit.slice(0, 9) ?? ""}?`}
      >
        <Stack gap="sm">
          <Text size="sm">
            This restores the <b>workspace files</b> (plugin, notes, analysis,
            drive.yaml) to{" "}
            <b>{confirm?.label || confirm?.commit.slice(0, 9)}</b>.
          </Text>
          <Text size="sm">
            <b>VM state is untouched</b> — revert a VM snapshot explicitly if
            you want the disks back too (the save-point records which snapshot
            each instance was on).
          </Text>
          <Text size="sm" c="dimmed">
            The current state is auto-committed first as a safety net, so
            nothing is ever lost.
          </Text>
          <Group justify="flex-end">
            <Button variant="subtle" onClick={() => setConfirm(null)}>
              Cancel
            </Button>
            <Button
              color="orange"
              loading={restore.isPending}
              onClick={() =>
                restore.mutate(confirm!.commit, {
                  onSuccess: () => setConfirm(null),
                })
              }
            >
              Restore workspace
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  );
}
