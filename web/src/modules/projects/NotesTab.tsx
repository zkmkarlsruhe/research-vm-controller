import {
  Badge,
  Card,
  Group,
  Stack,
  Text as MText,
  Textarea,
} from "@mantine/core";
import { useParams } from "react-router-dom";

import { useYNotes } from "./useYNotes";

// Per-project Notes — now real-time + multi-user safe. Edits sync over a WebSocket as
// a Yjs CRDT (rvmc/notes_sync.py): concurrent editors merge character-wise instead of
// last-write-wins, and changes appear near-instantly for everyone viewing this project.
// No explicit Save: the shared document is persisted server-side on every change.
export function NotesTab() {
  const { pid = "" } = useParams();
  const { text, setText, status } = useYNotes(pid);

  const badge =
    status === "connected" ? (
      <Badge color="green" variant="light">
        Live
      </Badge>
    ) : status === "connecting" ? (
      <Badge color="yellow" variant="light">
        Connecting…
      </Badge>
    ) : (
      <Badge color="red" variant="light">
        Offline — edits not syncing
      </Badge>
    );

  return (
    <Card withBorder>
      <Stack>
        <Group justify="space-between">
          <MText size="sm" c="dimmed">
            Shared notes — changes save and sync automatically to everyone on
            this project.
          </MText>
          {badge}
        </Group>
        <Textarea
          autosize
          minRows={12}
          placeholder="Project notes (markdown)…"
          value={text}
          onChange={(e) => setText(e.currentTarget.value)}
          disabled={status !== "connected"}
        />
      </Stack>
    </Card>
  );
}
