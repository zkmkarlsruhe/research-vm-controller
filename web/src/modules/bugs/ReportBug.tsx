import { useState } from "react";
import {
  Button,
  Code,
  Group,
  Modal,
  ScrollArea,
  Stack,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { IconBug } from "@tabler/icons-react";
import { useMutation } from "@tanstack/react-query";
import { useLocation } from "react-router-dom";

import { post } from "../../lib/api";
import {
  clearTrail,
  getChatThread,
  getClientErrors,
  getTrail,
  recordAction,
} from "../../lib/breadcrumbs";
import type { BugReportFiled } from "../model";

const APP_VERSION = (import.meta.env.VITE_APP_VERSION as string) ?? "";

// Derive the project + instance ids from the current SPA route so the report's
// backend snapshot (logs + screenshot) targets the right VM. Routes look like
// /projects/<pid>/vm/<iid> or /instances/<iid>/panel.
function idsFromPath(path: string): { pid: string; iid: string } {
  const proj = path.match(/\/projects\/([^/]+)/);
  const vm = path.match(/\/vm\/([^/]+)/) || path.match(/\/instances\/([^/]+)/);
  return { pid: proj?.[1] ?? "", iid: vm?.[1] ?? "" };
}

/**
 * "Report a problem" — the global, always-available affordance (research/35 v1).
 *
 * Captures and packages, on click: the context (route + derived project/instance +
 * app version + timestamp; user/role are filled server-side from auth), the
 * breadcrumb TRAIL (recent route changes / actions / API calls + responses-errors),
 * the current chat transcript (incl. "(OWUI error …)" replies), and the collected
 * client errors. POSTs to /api/v1/bug-reports, where the controller enriches it with
 * the backend log snapshot + a VM screenshot. Use `variant="prominent"` for the copy
 * shown near the chat/VM view; the default is the compact header icon button.
 */
export function ReportBug({
  variant = "icon",
}: {
  variant?: "icon" | "prominent";
}) {
  const loc = useLocation();
  const [opened, setOpened] = useState(false);
  const [title, setTitle] = useState("");
  const [note, setNote] = useState("");

  const { pid, iid } = idsFromPath(loc.pathname);

  const submit = useMutation({
    mutationFn: () => {
      recordAction("report_bug:submit", { route: loc.pathname });
      return post<BugReportFiled>("/api/v1/bug-reports", {
        project: pid,
        instance: iid,
        route: loc.pathname,
        app_version: APP_VERSION,
        client_ts: new Date().toISOString(),
        title: title.trim(),
        note: note.trim(),
        trail: getTrail(),
        chat: getChatThread(),
        client_errors: getClientErrors(),
      });
    },
    onSuccess: (r) => {
      notifications.show({
        color: "green",
        title: "Problem reported",
        message: `Thanks — your report (${r.id}) was sent to the admins.`,
      });
      setTitle("");
      setNote("");
      clearTrail();
      setOpened(false);
    },
    onError: (e: any) =>
      notifications.show({
        color: "red",
        title: "Could not file the report",
        message: e?.response?.data?.detail ?? String(e),
      }),
  });

  const trail = getTrail();
  const recentErrors = trail.filter((c) => c.kind === "error").length;

  return (
    <>
      {variant === "prominent" ? (
        <Button
          size="xs"
          color="red"
          variant="light"
          leftSection={<IconBug size={14} />}
          onClick={() => setOpened(true)}
        >
          Report a problem
        </Button>
      ) : (
        <Tooltip label="Report a problem">
          <Button
            size="compact-sm"
            variant="subtle"
            color="red"
            leftSection={<IconBug size={16} />}
            onClick={() => setOpened(true)}
          >
            Report
          </Button>
        </Tooltip>
      )}

      <Modal
        opened={opened}
        onClose={() => setOpened(false)}
        title="Report a problem"
        centered
        size="lg"
      >
        <Stack gap="sm">
          <Text size="sm" c="dimmed">
            This sends the admins a snapshot of what you were doing — the
            current view, the recent steps you took (including any failed
            requests), the chat in this panel, and the VM's logs + a screenshot
            — so they can see what went wrong.
          </Text>

          <TextInput
            label="Short summary (optional)"
            placeholder="e.g. chat says (OWUI error) when I ask it to start the VM"
            value={title}
            onChange={(e) => setTitle(e.currentTarget.value)}
          />
          <Textarea
            label="What happened? (optional)"
            placeholder="Describe what you expected vs. what you got."
            autosize
            minRows={3}
            value={note}
            onChange={(e) => setNote(e.currentTarget.value)}
          />

          <div>
            <Text size="xs" fw={500} mb={4}>
              Captured automatically
            </Text>
            <Group gap={6} mb={4}>
              <Code>{loc.pathname}</Code>
              {pid && <Code>project {pid}</Code>}
              {iid && <Code>vm {iid}</Code>}
            </Group>
            <Text size="xs" c="dimmed">
              {trail.length} trail step{trail.length === 1 ? "" : "s"}
              {recentErrors > 0
                ? ` · ${recentErrors} recent error${recentErrors === 1 ? "" : "s"}`
                : ""}
              {iid
                ? " · VM logs + screenshot will be attached server-side"
                : ""}
            </Text>
            {trail.length > 0 && (
              <ScrollArea h={120} mt={6}>
                <Stack gap={2}>
                  {trail
                    .slice(-12)
                    .reverse()
                    .map((c, i) => (
                      <Text
                        key={i}
                        size="xs"
                        c={c.kind === "error" ? "red" : "dimmed"}
                        style={{ fontFamily: "monospace" }}
                      >
                        [{c.kind}] {c.label}
                      </Text>
                    ))}
                </Stack>
              </ScrollArea>
            )}
          </div>

          <Group justify="flex-end">
            <Button variant="default" onClick={() => setOpened(false)}>
              Cancel
            </Button>
            <Button
              color="red"
              loading={submit.isPending}
              onClick={() => submit.mutate()}
            >
              Send report
            </Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
