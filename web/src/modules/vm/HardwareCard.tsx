import { useEffect, useState } from "react";
import {
  Alert,
  Badge,
  Button,
  Card,
  Collapse,
  Divider,
  Group,
  Loader,
  NumberInput,
  Select,
  Stack,
  Switch,
  Text,
  Textarea,
  Title,
} from "@mantine/core";
import { notifications } from "@mantine/notifications";
import {
  IconAlertTriangle,
  IconChevronDown,
  IconChevronRight,
  IconDownload,
} from "@tabler/icons-react";
import { useMutation, useQuery } from "@tanstack/react-query";

import { get, post, put } from "../../lib/api";
import type { Hardware, SetHardwareResult } from "../model";

const err = (e: any) =>
  notifications.show({
    color: "red",
    message: e?.response?.data?.detail ?? String(e),
  });

// human label + hint per knob; the value enums match the backend (rvmc/api.py Hardware)
const DISPLAY = [
  { value: "qxl", label: "QXL (recommended — fixes mouse/resolution)" },
  { value: "vga", label: "Standard VGA" },
  { value: "cirrus", label: "Cirrus (very old guests)" },
  { value: "virtio", label: "VirtIO (needs guest driver)" },
];
const NET = [
  { value: "rtl8139", label: "Realtek RTL8139 (XP/9x default)" },
  { value: "e1000", label: "Intel e1000" },
  { value: "pcnet", label: "AMD PCnet" },
  { value: "ne2k_pci", label: "NE2000 PCI" },
  { value: "virtio", label: "VirtIO (needs guest driver)" },
  { value: "none", label: "No network card" },
];
const SOUND = [
  { value: "none", label: "No sound card" },
  { value: "ac97", label: "Intel AC'97" },
  { value: "ich6", label: "Intel ICH6 (HD audio)" },
  { value: "sb16", label: "Sound Blaster 16 (DOS / very old)" },
  { value: "es1370", label: "Ensoniq ES1370" },
  { value: "pcspk", label: "PC speaker" },
];
const BOOT = [
  { value: "hd", label: "Hard disk" },
  { value: "cdrom", label: "CD-ROM" },
];
const MACHINE = [
  { value: "pc-i440fx", label: "PC (i440FX — best for legacy OSes)" },
  { value: "q35", label: "Q35 (modern chipset)" },
];
// autostart applies immediately; every other knob is written to the persistent
// config and only takes effect on the next boot while the VM is running.
const LIVE_KEYS = new Set(["autostart"]);

export function HardwareCard({ iid, admin }: { iid: string; admin: boolean }) {
  const hw = useQuery({
    queryKey: ["hardware", iid],
    queryFn: () => get<Hardware>(`/api/v1/instances/${iid}/hardware`),
  });
  // draft holds only the fields the user has touched; we diff against server state on save
  const [draft, setDraft] = useState<Partial<Hardware>>({});
  const set = <K extends keyof Hardware>(k: K, v: Hardware[K]) =>
    setDraft((d) => ({ ...d, [k]: v }));
  const val = <K extends keyof Hardware>(k: K): Hardware[K] | undefined =>
    (k in draft ? draft[k] : hw.data?.[k]) as Hardware[K] | undefined;

  const save = useMutation({
    mutationFn: () =>
      put<SetHardwareResult>(`/api/v1/instances/${iid}/hardware`, draft),
    onSuccess: (r) => {
      notifications.show({
        color: r.shutdown_required ? "yellow" : "green",
        message: r.note,
      });
      setDraft({});
      hw.refetch();
    },
    onError: err,
  });

  if (hw.isLoading)
    return (
      <Card withBorder>
        <Loader size="sm" />
      </Card>
    );
  if (!hw.data) return null;

  const changedKeys = Object.keys(draft).filter(
    (k) => draft[k as keyof Hardware] !== hw.data![k as keyof Hardware],
  );
  const dirty = changedKeys.length > 0;
  // hardware (non-autostart) edits only apply on next boot when the VM is running
  const touchedOffline = changedKeys.some((k) => !LIVE_KEYS.has(k));

  return (
    <Card withBorder>
      <Group justify="space-between" mb="xs">
        <Title order={6}>
          Hardware
          <Text span size="xs" c="dimmed" ml="xs">
            — common settings for this VM
          </Text>
        </Title>
        <Button
          size="xs"
          variant="light"
          leftSection={<IconDownload size={14} />}
          component="a"
          href={`/api/v1/instances/${iid}/domain.xml`}
          // download attr makes the browser save rather than navigate
          download
        >
          Export raw XML
        </Button>
      </Group>

      <Stack gap="sm">
        <Group grow>
          <NumberInput
            label="Memory (MB)"
            description="RAM available to the VM"
            min={64}
            step={256}
            value={val("memory_mb")}
            onChange={(v) => set("memory_mb", Number(v))}
          />
          <NumberInput
            label="Processors (vCPUs)"
            description="Number of virtual CPU cores"
            min={1}
            max={64}
            value={val("vcpus")}
            onChange={(v) => set("vcpus", Number(v))}
          />
        </Group>

        <Group grow>
          <Select
            label="Display adapter"
            description="QXL fixes the mouse / resolution on most legacy guests"
            data={DISPLAY}
            value={val("display_model")}
            allowDeselect={false}
            onChange={(v) => v && set("display_model", v)}
          />
          <NumberInput
            label="Video RAM (KiB)"
            description="Memory for the graphics card"
            min={1024}
            step={1024}
            value={val("video_ram_kib")}
            onChange={(v) => set("video_ram_kib", Number(v))}
          />
        </Group>

        <Group grow>
          <Select
            label="Network card"
            description="Legacy OSes need a specific NIC model"
            data={NET}
            value={val("net_model")}
            allowDeselect={false}
            onChange={(v) => v && set("net_model", v)}
          />
          <Select
            label="Sound card"
            description="Period audio is often essential to the artwork"
            data={SOUND}
            value={val("sound_model")}
            allowDeselect={false}
            onChange={(v) => v && set("sound_model", v)}
          />
        </Group>

        <Group grow>
          <Select
            label="Boot device"
            description="What the VM boots from first"
            data={BOOT}
            value={val("boot")}
            allowDeselect={false}
            onChange={(v) => v && set("boot", v)}
          />
          {admin ? (
            <Select
              label="Machine type"
              description="Advanced — chipset emulated"
              data={MACHINE}
              value={val("machine")}
              allowDeselect={false}
              onChange={(v) => v && set("machine", v)}
            />
          ) : (
            <div />
          )}
        </Group>

        <Group>
          <Switch
            label="USB tablet (precise / absolute mouse)"
            checked={!!val("usb_tablet")}
            onChange={(e) => set("usb_tablet", e.currentTarget.checked)}
          />
          <Switch
            label="Start automatically on host boot"
            checked={!!val("autostart")}
            onChange={(e) => set("autostart", e.currentTarget.checked)}
          />
        </Group>

        {touchedOffline && (
          <Alert color="yellow" icon={<IconAlertTriangle size={16} />} p="xs">
            Hardware changes apply on the VM's next shutdown &amp; boot if it is
            running now.
          </Alert>
        )}

        <Group justify="flex-end">
          <Button
            size="xs"
            disabled={!dirty}
            loading={save.isPending}
            onClick={() => save.mutate()}
          >
            Apply
          </Button>
        </Group>
      </Stack>

      {admin && <AdvancedXml iid={iid} />}
    </Card>
  );
}

// Advanced: the original raw-XML editor, admin-only, tucked behind a collapse.
function AdvancedXml({ iid }: { iid: string }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Divider my="sm" />
      <Group
        gap={6}
        style={{ cursor: "pointer" }}
        onClick={() => setOpen((o) => !o)}
      >
        {open ? <IconChevronDown size={16} /> : <IconChevronRight size={16} />}
        <Text size="sm" fw={600}>
          Advanced: edit raw domain XML
        </Text>
        <Badge size="xs" color="blue">
          admin
        </Badge>
      </Group>
      <Collapse expanded={open}>{open && <XmlEditor iid={iid} />}</Collapse>
    </>
  );
}

function XmlEditor({ iid }: { iid: string }) {
  const xml = useQuery({
    queryKey: ["xml", iid],
    queryFn: () => get<{ xml: string }>(`/api/v1/instances/${iid}/xml`),
  });
  const [draft, setDraft] = useState<string | null>(null);
  const after = () => {
    setDraft(null);
    xml.refetch();
  };
  const save = useMutation({
    mutationFn: () =>
      put<{ note?: string }>(`/api/v1/instances/${iid}/xml`, { xml: draft }),
    onSuccess: (r) => {
      notifications.show({ message: r?.note ?? "saved" });
      after();
    },
    onError: err,
  });
  const revert = useMutation({
    mutationFn: () => post(`/api/v1/instances/${iid}/xml/revert`, {}),
    onSuccess: () => {
      notifications.show({ message: "reverted to last-known-good" });
      after();
    },
    onError: err,
  });
  // sync server XML into the editor once loaded
  useEffect(() => {
    if (xml.data && draft === null) setDraft(xml.data.xml);
  }, [xml.data]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <Stack gap="xs" mt="xs">
      <Text size="xs" c="dimmed">
        Validated + backed up; applies on next boot.
      </Text>
      {xml.isLoading ? (
        <Loader size="sm" />
      ) : (
        <Textarea
          value={draft ?? ""}
          onChange={(e) => setDraft(e.currentTarget.value)}
          autosize
          minRows={8}
          maxRows={26}
          styles={{
            input: { fontFamily: "monospace", fontSize: 11, lineHeight: 1.35 },
          }}
        />
      )}
      <Group justify="flex-end" gap="xs">
        <Button
          size="xs"
          variant="light"
          color="orange"
          onClick={() => revert.mutate()}
          loading={revert.isPending}
        >
          Revert
        </Button>
        <Button
          size="xs"
          disabled={draft === null || draft === xml.data?.xml}
          onClick={() => save.mutate()}
          loading={save.isPending}
        >
          Save XML
        </Button>
      </Group>
    </Stack>
  );
}
