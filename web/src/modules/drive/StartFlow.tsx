import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Loader,
  Progress,
  Select,
  Stack,
  Stepper,
  Table,
  Text,
  TextInput,
  Textarea,
  Title,
} from "@mantine/core";
import { Dropzone } from "@mantine/dropzone";
import {
  IconAlertTriangle,
  IconCheck,
  IconDisc,
  IconFileMusic,
  IconFlask,
  IconId,
  IconMicroscope,
  IconPackage,
  IconServer,
  IconUpload,
  IconX,
} from "@tabler/icons-react";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";

import { AXIOS } from "../../lib/axios";
import { del, get, post } from "../../lib/api";
import type { DataLink } from "../model";
import { useCatalog, useInstances } from "../instances/hooks";
import { VmsTab } from "../projects/VmsTab";
import { HelperSuggestionsPanel } from "./HelpersTab";
import {
  analysisAwaiting,
  analysisRunning,
  fmtBytes,
  helpersComplete,
  isYoungProject,
  notifyErr,
  useAnalysisCancel,
  useAnalysisConfirm,
  useAnalysisReport,
  useAnalysisStart,
  useAnalysisStatus,
  useArtworkFiles,
  useDrive,
  useDrivePatch,
  useHelperSuggestions,
  type DriveManifest,
} from "./hooks";

// The project index route: while the artwork is young (intake/analysis, no VMs)
// the start flow IS the project page; afterwards the VMs grid takes over and the
// flow stays reachable under the Start tab.
export function ProjectIndex() {
  const { pid = "" } = useParams();
  const drive = useDrive(pid);
  const instances = useInstances(pid);
  if (drive.isLoading || instances.isLoading) return <Loader />;
  return isYoungProject(drive.data, (instances.data ?? []).length) ? (
    <StartFlow />
  ) : (
    <VmsTab />
  );
}

// "Bring in the artwork" — the project-start experience (research/68 §4).
// CRITICAL: every step's completed-state is DERIVED from server data (refetched
// on window focus), never from local wizard state — resumable across sessions
// and shared between conservators.
export function StartFlow() {
  const { pid = "" } = useParams();
  const drive = useDrive(pid);
  const artwork = useArtworkFiles(pid);
  const status = useAnalysisStatus(pid);
  const instances = useInstances(pid);
  const suggestions = useHelperSuggestions(pid);
  const dl = useQuery({
    queryKey: ["datalink", pid],
    queryFn: () => get<DataLink>(`/api/v1/projects/${pid}/datalink`),
    enabled: !!pid,
    refetchOnWindowFocus: true,
  });

  const [override, setOverride] = useState<number | null>(null);

  if (drive.isLoading) return <Loader />;
  if (!drive.data)
    return (
      <Alert color="gray" variant="light" title="No artwork drive">
        This project predates the artwork drive — the lifecycle flow is not
        available here.
      </Alert>
    );

  const done = [
    !!drive.data.artwork.title, // a. identity
    (artwork.data ?? []).length > 0, // b. the original
    !!status.data?.report_ready, // c. autopsy
    (instances.data ?? []).length > 0, // d. base VM
    helpersComplete(suggestions.data), // e. helpers
    !!dl.data?.status.iso_built, // f. into the workbench
  ];
  const firstIncomplete = done.indexOf(false);
  const active =
    override ?? (firstIncomplete === -1 ? done.length : firstIncomplete);

  const step = (
    label: string,
    description: string,
    idx: number,
    icon: React.ReactNode,
    body: React.ReactNode,
  ) => (
    <Stepper.Step
      label={label}
      description={description}
      icon={done[idx] ? <IconCheck size={18} /> : icon}
      color={done[idx] ? "teal" : undefined}
    >
      {body}
    </Stepper.Step>
  );

  return (
    <Stack>
      <div>
        <Title order={4}>Bring in the artwork</Title>
        <Text size="sm" c="dimmed">
          From the original bundle to a running research VM — each step reflects
          the drive's real state, so anyone can pick up where this was left.
        </Text>
      </div>

      <Stepper
        active={active}
        onStepClick={setOverride}
        orientation="vertical"
        allowNextStepsSelect
        size="sm"
      >
        {step(
          "Identity",
          "who / what / when it arrived",
          0,
          <IconId size={18} />,
          <IdentityStep pid={pid} m={drive.data} />,
        )}
        {step(
          "The original",
          "the immutable bundle",
          1,
          <IconFileMusic size={18} />,
          <OriginalStep pid={pid} />,
        )}
        {step(
          "Autopsy",
          "static analysis of the bundle",
          2,
          <IconMicroscope size={18} />,
          <AutopsyStep pid={pid} />,
        )}
        {step(
          "Base VM",
          "clone & boot the era-correct machine",
          3,
          <IconServer size={18} />,
          <BaseVmStep pid={pid} />,
        )}
        {step(
          "Helpers",
          "stock the runtimes it needs",
          4,
          <IconPackage size={18} />,
          <HelperSuggestionsPanel pid={pid} compact />,
        )}
        {step(
          "Into the workbench",
          "the artwork CD reaches the guest",
          5,
          <IconDisc size={18} />,
          <WorkbenchStep pid={pid} />,
        )}
        <Stepper.Completed>
          <Alert
            color="teal"
            variant="light"
            title="The artwork is in the workbench"
          >
            Everything is staged: original + helpers ride the CD, the VM is up.
            Continue in the VMs tab — and set save-points as the work
            progresses.
          </Alert>
        </Stepper.Completed>
      </Stepper>
    </Stack>
  );
}

// --- a. Identity --------------------------------------------------------------
function IdentityStep({ pid, m }: { pid: string; m: DriveManifest }) {
  const save = useDrivePatch(pid);
  const [title, setTitle] = useState(m.artwork.title);
  const [artist, setArtist] = useState(m.artwork.artist);
  const [received, setReceived] = useState(m.artwork.received);
  const note = m.artwork.provenance["note"];
  const [prov, setProv] = useState(typeof note === "string" ? note : "");

  return (
    <Card withBorder maw={560}>
      <Stack gap="xs">
        <TextInput
          label="Title"
          placeholder="A sample work"
          required
          value={title}
          onChange={(e) => setTitle(e.currentTarget.value)}
        />
        <TextInput
          label="Artist"
          placeholder="…"
          value={artist}
          onChange={(e) => setArtist(e.currentTarget.value)}
        />
        <TextInput
          label="Received"
          type="date"
          value={received}
          onChange={(e) => setReceived(e.currentTarget.value)}
        />
        <Textarea
          label="Provenance"
          placeholder="Where it came from, on what medium, license…"
          autosize
          minRows={2}
          value={prov}
          onChange={(e) => setProv(e.currentTarget.value)}
        />
        <Group justify="flex-end">
          <Button
            size="xs"
            loading={save.isPending}
            disabled={!title.trim()}
            onClick={() =>
              save.mutate({
                title: title.trim(),
                artist,
                received,
                // full provenance object — keep existing keys, update the note
                provenance: { ...m.artwork.provenance, note: prov },
              })
            }
          >
            Save identity
          </Button>
        </Group>
      </Stack>
    </Card>
  );
}

// --- b. The original ------------------------------------------------------------
function OriginalStep({ pid }: { pid: string }) {
  const qc = useQueryClient();
  const files = useArtworkFiles(pid);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["artwork", pid] });
    qc.invalidateQueries({ queryKey: ["datalink", pid] }); // the CD grafts artwork/
  };

  const upload = useMutation({
    mutationFn: (file: File) => {
      const fd = new FormData();
      fd.append("file", file);
      return AXIOS.post(`/api/v1/projects/${pid}/artwork`, fd).then(
        (r) => r.data,
      );
    },
    onSuccess: () => {
      invalidate();
      notifications.show({
        color: "green",
        message: "Original stored on the drive",
      });
    },
    onError: notifyErr, // 409 = name collision, the backend explains the immutability rule
  });

  const remove = useMutation({
    mutationFn: (name: string) =>
      del(`/api/v1/projects/${pid}/artwork/${encodeURIComponent(name)}`),
    onSuccess: () => {
      invalidate();
      notifications.show({ color: "gray", message: "Removed from artwork/" });
    },
    onError: notifyErr,
  });

  return (
    <Stack maw={640}>
      <Dropzone
        onDrop={(dropped) => dropped.forEach((f) => upload.mutate(f))}
        loading={upload.isPending}
        multiple
      >
        <Group
          justify="center"
          gap="xl"
          mih={90}
          style={{ pointerEvents: "none" }}
        >
          <Dropzone.Accept>
            <IconUpload size={32} />
          </Dropzone.Accept>
          <Dropzone.Reject>
            <IconX size={32} />
          </Dropzone.Reject>
          <Dropzone.Idle>
            <IconFileMusic size={32} style={{ opacity: 0.5 }} />
          </Dropzone.Idle>
          <div>
            <Text size="sm">
              Drop the artwork's ORIGINAL bundle here (or click to pick)
            </Text>
            <Text size="xs" c="dimmed">
              Stored as-is in <Code>artwork/</Code>, never modified — everything
              else is derived from it.
            </Text>
          </div>
        </Group>
      </Dropzone>

      {(files.data ?? []).length > 0 && (
        <Card withBorder padding="xs">
          <Table verticalSpacing={4}>
            <Table.Tbody>
              {files.data!.map((f) => (
                <Table.Tr key={f.name}>
                  <Table.Td>
                    <Code>{f.name}</Code>
                  </Table.Td>
                  <Table.Td>{fmtBytes(f.size)}</Table.Td>
                  <Table.Td>
                    <Badge size="xs" color="gray" variant="light">
                      immutable
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Group justify="flex-end">
                      <Button
                        size="compact-xs"
                        variant="subtle"
                        color="red"
                        loading={
                          remove.isPending && remove.variables === f.name
                        }
                        onClick={() => remove.mutate(f.name)}
                      >
                        delete
                      </Button>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </Stack>
  );
}

// --- c. Autopsy -------------------------------------------------------------------
function AutopsyStep({ pid }: { pid: string }) {
  const status = useAnalysisStatus(pid);
  const start = useAnalysisStart(pid);
  const confirm = useAnalysisConfirm(pid);
  const cancel = useAnalysisCancel(pid);
  const running = analysisRunning(status.data);
  const awaiting = analysisAwaiting(status.data);
  const ready = !!status.data?.report_ready;
  const report = useAnalysisReport(pid, ready);
  const pf = status.data?.preflight;

  return (
    <Stack maw={640}>
      {!ready && !running && !awaiting && (
        <Group>
          <Button
            size="xs"
            leftSection={<IconFlask size={14} />}
            loading={start.isPending}
            onClick={() => start.mutate(undefined)}
          >
            Run analysis
          </Button>
          {status.data?.status === "failed" && (
            <Badge color="red" variant="light">
              last run failed — try again
            </Badge>
          )}
        </Group>
      )}

      {/* STEP 1.5 PAUSE — the upload looks like it bundles a runtime installer. NEVER a rejection:
          an installer CAN be the artwork (a self-installing / packed work). The researcher decides. */}
      {awaiting && (
        <Alert
          color="yellow"
          variant="light"
          icon={<IconAlertTriangle size={18} />}
          title="Preflight — is this only the artwork?"
        >
          <Stack gap="xs">
            {pf?.message ? (
              <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>
                {pf.message}
              </Text>
            ) : (
              <Text size="sm">
                The upload looks like it bundles a runtime installer alongside
                the art.
              </Text>
            )}
            {pf?.installers && Object.keys(pf.installers).length > 0 && (
              <Stack gap={2}>
                {Object.entries(pf.installers).map(([dest, kind]) => (
                  <Text size="xs" key={dest}>
                    <Code>{dest}</Code>{" "}
                    <Badge size="xs" variant="light">
                      {kind}
                    </Badge>
                  </Text>
                ))}
              </Stack>
            )}
            {!!pf?.total_members && (
              <Text size="xs" c="dimmed">
                {pf.installer_members} of {pf.total_members} unpacked members
                live under an installer subtree.
              </Text>
            )}
            <Group gap="xs" mt={4}>
              <Button
                size="xs"
                color="blue"
                loading={confirm.isPending}
                onClick={() => confirm.mutate()}
              >
                Proceed — this is the artwork
              </Button>
              <Button
                size="xs"
                color="red"
                variant="light"
                loading={cancel.isPending}
                onClick={() => cancel.mutate()}
              >
                Cancel &amp; re-upload artwork-only files
              </Button>
            </Group>
            <Text size="xs" c="dimmed">
              A self-installing or Python-packed work is a legitimate artwork —
              preflight only asks, it never rejects.
            </Text>
          </Stack>
        </Alert>
      )}

      {running && (
        <Card withBorder padding="xs">
          <Text size="sm" mb={6}>
            Autopsy running ({status.data?.status})…
          </Text>
          <Progress value={100} animated />
        </Card>
      )}

      {ready && report.data && (
        <Card withBorder padding="sm">
          <Stack gap={4}>
            <Group gap="xs">
              <Badge color="teal">report ready</Badge>
              {report.data.manifest.work_kind && (
                <Badge variant="light">{report.data.manifest.work_kind}</Badge>
              )}
            </Group>
            {report.data.manifest.verdict && (
              <Text size="sm">{report.data.manifest.verdict}</Text>
            )}
            {report.data.manifest.entry_point && (
              <Text size="sm">
                Entry point:{" "}
                <Code>{report.data.manifest.entry_point.path}</Code>{" "}
                <Text span size="xs" c="dimmed">
                  ({report.data.manifest.entry_point.kind})
                </Text>
              </Text>
            )}
            {report.data.suggestions.suggested_base_vm?.pick && (
              <Text size="sm">
                Suggested base VM:{" "}
                <b>{report.data.suggestions.suggested_base_vm.pick}</b>
              </Text>
            )}
            {(report.data.suggestions.suggested_tools ?? []).length > 0 && (
              <Text size="sm">
                Suggested runtimes:{" "}
                {report.data.suggestions
                  .suggested_tools!.map((t) => t.tool_id)
                  .join(", ")}
              </Text>
            )}
            <Text size="sm">
              <Link to={`/projects/${pid}/analysis`}>Full report →</Link>
            </Text>
          </Stack>
        </Card>
      )}
    </Stack>
  );
}

// --- d. Base VM -----------------------------------------------------------------
// The researcher SEES the report first, then picks era-correct machine(s). A conservator often
// wants to try more than one (e.g. WinXP AND Win2000) to compare fidelity — so this is a
// MULTI-select: every checked base is cloned & booted, one VM each.
function BaseVmStep({ pid }: { pid: string }) {
  const qc = useQueryClient();
  const catalog = useCatalog();
  const status = useAnalysisStatus(pid);
  const instances = useInstances(pid);
  const report = useAnalysisReport(pid, !!status.data?.report_ready);
  const [bases, setBases] = useState<string[] | null>(null);

  const suggested = useMemo(
    () => status.data?.catalog_matches ?? [],
    [status.data],
  );
  // Pre-check the analysis' catalog match(es) once known (the researcher's pick wins after).
  useEffect(() => {
    if (bases === null && suggested.length > 0) setBases(suggested);
  }, [bases, suggested]);
  const selected = bases ?? [];

  // The same start-VM call the VMs tab uses — fired once PER checked base (N VMs, one per golden).
  const start = useMutation({
    mutationFn: (ids: string[]) =>
      Promise.all(
        ids.map((base_id) =>
          post(`/api/v1/projects/${pid}/instances`, { base_id }),
        ),
      ),
    onSuccess: (_res, ids) => {
      qc.invalidateQueries({ queryKey: ["instances", pid] });
      qc.invalidateQueries({ queryKey: ["drive", pid] });
      notifications.show({
        color: "green",
        message: `${ids.length} VM${ids.length > 1 ? "s" : ""} cloned & booting`,
      });
    },
    onError: notifyErr,
  });

  const have = instances.data ?? [];
  const m = report.data?.manifest;
  const sug = report.data?.suggestions?.suggested_base_vm;

  const toggle = (id: string, on: boolean) =>
    setBases((cur) => {
      const set = new Set(cur ?? suggested);
      if (on) set.add(id);
      else set.delete(id);
      return [...set];
    });

  return (
    <Stack maw={560}>
      {/* Report recap — the analyst's verdict + suggestion, shown BEFORE the golden pick so the
          choice is informed (the full report lives one link away). */}
      {report.data && (
        <Card withBorder padding="sm">
          <Stack gap={4}>
            {m?.verdict && <Text size="sm">{m.verdict}</Text>}
            {m?.entry_point && (
              <Text size="xs" c="dimmed">
                Entry point: <Code>{m.entry_point.path}</Code> (
                {m.entry_point.kind})
              </Text>
            )}
            {sug?.pick && (
              <Text size="sm">
                Suggested base VM: <b>{sug.pick}</b>
                {sug.alternatives?.length ? (
                  <Text span size="xs" c="dimmed">
                    {" "}
                    (alt: {sug.alternatives.join(", ")})
                  </Text>
                ) : null}
              </Text>
            )}
            <Text size="xs">
              <Link to={`/projects/${pid}/analysis`}>Full report →</Link>
            </Text>
          </Stack>
        </Card>
      )}

      {have.length > 0 && (
        <Alert color="teal" variant="light">
          {have.length} VM{have.length > 1 ? "s" : ""} in the project —{" "}
          <Link to={`/projects/${pid}`}>open the VMs tab</Link>. Clone more
          below if needed.
        </Alert>
      )}
      {catalog.isLoading ? (
        <Loader size="sm" />
      ) : (
        <Stack gap={6}>
          {(catalog.data ?? []).map((b) => (
            <Checkbox
              key={b.id}
              checked={selected.includes(b.id)}
              onChange={(e) => toggle(b.id, e.currentTarget.checked)}
              label={
                <Group gap="xs">
                  <Text size="sm">{b.name ?? b.id}</Text>
                  <Text size="xs" c="dimmed">
                    {b.os}
                  </Text>
                  {suggested.includes(b.id) && (
                    <Badge size="xs" color="blue" variant="light">
                      suggested
                    </Badge>
                  )}
                </Group>
              }
            />
          ))}
        </Stack>
      )}
      <Group>
        <Button
          size="xs"
          disabled={selected.length === 0}
          loading={start.isPending}
          onClick={() => start.mutate(selected)}
        >
          Clone &amp; boot{selected.length > 1 ? ` ${selected.length} VMs` : ""}
        </Button>
        {suggested.length === 0 && status.data?.base_suggestion && (
          <Text size="xs" c="dimmed">
            Analysis suggests “{status.data.base_suggestion}” — no catalog base
            matches it yet.
          </Text>
        )}
      </Group>
    </Stack>
  );
}

// --- f. Into the workbench ---------------------------------------------------------
function WorkbenchStep({ pid }: { pid: string }) {
  const qc = useQueryClient();
  const instances = useInstances(pid);
  const dl = useQuery({
    queryKey: ["datalink", pid],
    queryFn: () => get<DataLink>(`/api/v1/projects/${pid}/datalink`),
    enabled: !!pid,
    refetchOnWindowFocus: true,
  });

  const running = (instances.data ?? []).filter((i) => i.state === "running");
  const [target, setTarget] = useState<string | null>(null);
  useEffect(() => {
    if (target === null && running.length > 0) setTarget(running[0].id);
  }, [target, running]);

  const attach = useMutation({
    mutationFn: (iid: string) =>
      post(`/api/v1/instances/${iid}/datalink/attach`, {}),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["datalink", pid] });
      notifications.show({
        color: "green",
        message: "Artwork CD inserted into the VM",
      });
    },
    onError: notifyErr,
  });

  const built = !!dl.data?.status.iso_built;
  const screenTo = target ?? running[0]?.id ?? (instances.data ?? [])[0]?.id;

  return (
    <Stack maw={640}>
      <Text size="sm">
        The data-link CD carries <Code>artwork/</Code> + <Code>helpers/</Code>{" "}
        into the guest — no manual upload step.
      </Text>
      <Group align="end">
        <Select
          label="Running VM"
          placeholder={
            running.length ? "pick a VM" : "no running VM — boot one first"
          }
          data={running.map((i) => ({
            value: i.id,
            label: `${i.name || i.id} (${i.base})`,
          }))}
          value={target}
          onChange={setTarget}
          disabled={!running.length}
          style={{ minWidth: 240 }}
        />
        <Button
          size="sm"
          leftSection={<IconDisc size={16} />}
          loading={attach.isPending}
          disabled={!target}
          onClick={() => attach.mutate(target!)}
        >
          Attach artwork CD
        </Button>
        {built && (
          <Badge color="teal" variant="light">
            ISO built
          </Badge>
        )}
      </Group>
      <Group gap="xs">
        {screenTo && (
          <Text size="sm">
            <Link to={`/projects/${pid}/vm/${screenTo}`}>
              Open the VM screen →
            </Link>
          </Text>
        )}
        <Text size="xs" c="dimmed">
          Inside the guest, <Code>http://vmctl.local/</Code> serves the same
          files over HTTP.
        </Text>
      </Group>
    </Stack>
  );
}
