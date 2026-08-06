import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Card,
  Group,
  Select,
  Switch,
  Text,
  TextInput,
  Title,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { post, put } from "../../lib/api";
import { isAdminRole, useMe } from "../../lib/auth";
import {
  WBC_SPEEDS,
  useWbcGlobal,
  type WbcBackfillResult,
  type WbcGlobal,
} from "./hooks";

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

// YYYYMMDD <-> yyyy-mm-dd for the native date input
const toInput = (d: string) =>
  d?.length === 8 ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6, 8)}` : "";
const fromInput = (s: string) => s.replaceAll("-", "");

/**
 * Admin-only stack-wide control for the per-project wayback proxy. Lives in the
 * project-list view (NOT the chat panel). Renders nothing for non-admins.
 *
 * Semantics: "auto-enable" gives every project its OWN wbc instance enabled by
 * default (per-project WARCs/config preserved) — it is NOT one shared proxy.
 */
export function WbcAdminPanel() {
  const me = useMe();
  const admin = isAdminRole(me.data?.role);
  const qc = useQueryClient();
  const global = useWbcGlobal(admin);

  // local form mirror so the controls feel snappy; reset when server data loads
  const [form, setForm] = useState<Partial<WbcGlobal>>({});
  useEffect(() => {
    if (global.data) setForm({});
  }, [global.dataUpdatedAt]);
  const view = { ...(global.data ?? {}), ...form } as WbcGlobal;

  const save = useMutation({
    mutationFn: (patch: Partial<WbcGlobal>) =>
      put<WbcGlobal>("/api/v1/admin/wbc/defaults", patch),
    onSuccess: (g) => {
      qc.setQueryData(["wbc-global"], g);
      setForm({});
      notifications.show({
        color: "teal",
        message: "Wayback proxy defaults saved",
      });
    },
    onError: err,
  });

  const enableAll = useMutation({
    mutationFn: () =>
      post<{ results: WbcBackfillResult[] }>("/api/v1/admin/wbc/enable-all"),
    onSuccess: (r) => {
      const ok = r.results.filter((x) => x.ok).length;
      const failed = r.results.length - ok;
      qc.invalidateQueries({ queryKey: ["wbc"] });
      notifications.show({
        color: failed ? "yellow" : "green",
        message:
          `Wayback proxy enabled for ${ok}/${r.results.length} projects` +
          (failed ? ` (${failed} failed — image built?)` : ""),
      });
    },
    onError: err,
  });

  if (!admin) return null;

  const dirty = Object.keys(form).length > 0;

  return (
    <Card withBorder>
      <Title order={5} mb={4}>
        Wayback proxy — system-wide
      </Title>
      <Text size="xs" c="dimmed" mb="sm">
        Auto-enable gives every project its own wayback proxy instance
        (per-project WARCs &amp; config preserved), enabled by default and
        inheriting the defaults below. New projects pick these up automatically;
        use the button to backfill existing ones.
      </Text>

      <Switch
        label="Auto-enable wayback proxy for all projects"
        checked={view.auto_enable ?? false}
        disabled={global.isLoading}
        onChange={(e) =>
          setForm((f) => ({ ...f, auto_enable: e.currentTarget.checked }))
        }
        mb="sm"
      />
      <Switch
        label="Auto-configure guest browser proxy on VM start"
        description="When a VM boots in a wbc-enabled project, point its browser proxy at the project's wbc automatically. New projects inherit this; per-project tab can override."
        checked={view.auto_proxy ?? true}
        disabled={global.isLoading}
        onChange={(e) =>
          setForm((f) => ({ ...f, auto_proxy: e.currentTarget.checked }))
        }
        mb="sm"
      />
      <Switch
        label="HTTPS via trusted MITM CA"
        description="Terminate TLS at the proxy with a per-stack root CA the guest is made to trust, so https artworks resolve through the archive with no cert warning. New projects inherit this; per-project tab can override. The CA is installed into the guest when the proxy is applied."
        checked={view.https ?? true}
        disabled={global.isLoading}
        onChange={(e) =>
          setForm((f) => ({ ...f, https: e.currentTarget.checked }))
        }
        mb="md"
      />

      <Group align="end" wrap="wrap">
        <TextInput
          type="date"
          label="Default snapshot date"
          description="Year/date new projects prefer"
          value={toInput(view.target_date ?? "")}
          onChange={(e) =>
            setForm((f) => ({
              ...f,
              target_date: fromInput(e.currentTarget.value),
            }))
          }
        />
        <Select
          label="Default speed"
          description="Period-accurate throttle"
          data={WBC_SPEEDS as unknown as string[]}
          value={view.speed ?? "56k"}
          onChange={(v) => v && setForm((f) => ({ ...f, speed: v as any }))}
          style={{ width: 130 }}
        />
        <Select
          label="Default access"
          description="open = any URL"
          data={["open", "allowlist"]}
          value={view.access_mode ?? "open"}
          onChange={(v) =>
            v && setForm((f) => ({ ...f, access_mode: v as any }))
          }
          style={{ width: 140 }}
        />
        <Button
          mt="lg"
          disabled={!dirty}
          loading={save.isPending}
          onClick={() => save.mutate(form)}
        >
          Save defaults
        </Button>
      </Group>

      <Group mt="md" gap="sm" align="center">
        <Button
          variant="light"
          color="grape"
          loading={enableAll.isPending}
          onClick={() => enableAll.mutate()}
        >
          Enable for all existing projects now
        </Button>
        <Text size="xs" c="dimmed">
          Brings up each project's proxy. Best-effort — needs the wbc image
          built.
        </Text>
      </Group>

      {global.isError && (
        <Alert color="gray" mt="md">
          Could not load defaults.
        </Alert>
      )}
    </Card>
  );
}
