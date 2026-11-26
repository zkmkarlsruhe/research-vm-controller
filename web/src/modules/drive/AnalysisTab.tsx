import { useState } from "react";
import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  List,
  Loader,
  Progress,
  ScrollArea,
  SegmentedControl,
  Stack,
  Table,
  Text,
  Title,
} from "@mantine/core";
import {
  IconFileTypePdf,
  IconFlask,
  IconMicroscope,
} from "@tabler/icons-react";
import { isAxiosError } from "axios";
import { useParams } from "react-router-dom";

import { Markdown } from "./Markdown";
import {
  analysisRunning,
  useAnalysisReport,
  useAnalysisStart,
  useAnalysisStatus,
  useArtworkFiles,
  useDrive,
  useKbDoc,
  type AnalysisManifest,
  type AnalysisReport,
  type AnalysisStatus,
} from "./hooks";

const LAYER_COLOR: Record<string, string> = {
  host: "blue",
  guest: "grape",
  network: "teal",
};

function LayerBadge({ layer }: { layer: string }) {
  return (
    <Badge size="xs" variant="light" color={LAYER_COLOR[layer] ?? "gray"}>
      {layer}
    </Badge>
  );
}

// definition-list row; renders nothing when the manifest doesn't carry the field
function Def({ label, value }: { label: string; value?: string | null }) {
  if (!value) return null;
  return (
    <Table.Tr>
      <Table.Td w={180}>
        <Text size="sm" c="dimmed">
          {label}
        </Text>
      </Table.Td>
      <Table.Td>
        <Text size="sm">{value}</Text>
      </Table.Td>
    </Table.Tr>
  );
}

export function AnalysisTab() {
  const { pid = "" } = useParams();
  const drive = useDrive(pid);
  const status = useAnalysisStatus(pid);
  const artwork = useArtworkFiles(pid);
  const start = useAnalysisStart(pid);

  const running = analysisRunning(status.data);
  const ready = !!status.data?.report_ready;
  const report = useAnalysisReport(pid, ready);

  const stage = drive.data?.stage ?? "";
  const hasArtwork = (artwork.data ?? []).length > 0;

  return (
    <Stack>
      <Group justify="space-between">
        <Group gap="xs">
          <IconMicroscope size={20} />
          <Title order={4}>Autopsy — static analysis</Title>
          {stage && (
            <Badge variant="light" color={stage === "intake" ? "gray" : "blue"}>
              stage: {stage}
            </Badge>
          )}
          {status.data && (
            <Badge
              color={
                ready
                  ? "teal"
                  : running
                    ? "yellow"
                    : status.data.status === "failed"
                      ? "red"
                      : "gray"
              }
              variant={ready || running ? "filled" : "light"}
            >
              {ready ? "report ready" : status.data.status || "not run"}
            </Badge>
          )}
        </Group>
        <Button
          size="xs"
          leftSection={<IconFlask size={14} />}
          loading={start.isPending}
          disabled={running || !hasArtwork}
          onClick={() => start.mutate(undefined)}
        >
          {ready ? "Re-run analysis" : "Run analysis"}
        </Button>
      </Group>

      {ready && status.data && <PdfLinks pid={pid} status={status.data} />}

      {!hasArtwork && !artwork.isLoading && (
        <Alert color="yellow" variant="light">
          No original bundle in <Code>artwork/</Code> yet — upload one in the
          Start flow first.
        </Alert>
      )}

      {running && (
        <Card withBorder>
          <Text size="sm" mb={6}>
            Autopsy is working through intake → static → think on the artwork
            bundle…
          </Text>
          <Progress value={100} animated />
        </Card>
      )}

      {ready && report.isLoading && <Loader />}
      {ready && report.isError && (
        <Alert color="red" title="Report could not be loaded">
          {(isAxiosError(report.error) &&
            report.error.response?.data?.detail) ||
            String(report.error)}
        </Alert>
      )}
      {ready && report.data && <Report pid={pid} report={report.data} />}
      {!ready && !running && status.data?.status === "failed" && (
        <Alert color="red" title="Analysis failed">
          The autopsy job reported a failure — re-run it, or check the autopsy
          service logs.
        </Alert>
      )}
    </Stack>
  );
}

// The PDFs follow the record by minutes (LLM narration, then the export): link them only once
// they are on the drive.
function PdfLinks({ pid, status }: { pid: string; status: AnalysisStatus }) {
  if (status.pdf_ready) {
    const href = (name: string) =>
      `/api/v1/projects/${pid}/analysis/pdf/${name}`;
    return (
      <Group gap="xs">
        <Button
          size="xs"
          variant="light"
          component="a"
          href={href("researcher-report.pdf")}
          leftSection={<IconFileTypePdf size={14} />}
        >
          Researcher report (PDF)
        </Button>
        <Button
          size="xs"
          variant="light"
          component="a"
          href={href("report.pdf")}
          leftSection={<IconFileTypePdf size={14} />}
        >
          Technical annex (PDF)
        </Button>
      </Group>
    );
  }
  if (status.pdf_pending) {
    return (
      <Group gap="xs" data-testid="pdf-pending">
        <Loader size="xs" />
        <Text size="sm" c="dimmed">
          PDF wird erzeugt
        </Text>
      </Group>
    );
  }
  return (
    <Text size="sm" c="dimmed">
      No PDF on the drive for this analysis.
    </Text>
  );
}

function Report({ pid, report }: { pid: string; report: AnalysisReport }) {
  const m = report.manifest;
  const rb = report.runbook;
  const sug = report.suggestions;

  return (
    <Stack>
      {/* --- What it is: manifest highlights as a definition list ------------- */}
      <Card withBorder>
        <Text fw={600} mb="xs">
          What it is
        </Text>
        {m.rerender && (
          <Text size="xs" c="dimmed" mb="xs" data-testid="rerender">
            Re-rendered {new Date(m.rerender.at).toLocaleString()} (autopsy{" "}
            {m.rerender.code_version}): base, runbook, requirements and verdict
            rebuilt from the stored findings; the narrative is the original
            run&rsquo;s.
          </Text>
        )}
        <Table verticalSpacing={4} withRowBorders={false}>
          <Table.Tbody>
            <Def label="Verdict" value={m.verdict} />
            <Def label="Work kind" value={m.work_kind} />
            <Def label="Confidence" value={m.confidence} />
            <Def
              label="Entry point"
              value={
                m.entry_point
                  ? `${m.entry_point.path} (${m.entry_point.kind})`
                  : undefined
              }
            />
            <Def label="Structure" value={m.structure?.tree_summary} />
            <Def
              label="Formats"
              value={
                m.structure?.formats?.length
                  ? m.structure.formats
                      .map((f) => `${f.format} ×${f.count}`)
                      .join(", ")
                  : undefined
              }
            />
            <Def
              label="Guest runtimes"
              value={m.layers?.guest?.runtime?.join(", ")}
            />
            <Def label="Host OS" value={m.layers?.host?.base_os ?? undefined} />
            <Def
              label="Architecture"
              value={m.layers?.host?.arch ?? undefined}
            />
            <Def
              label="Resolution"
              value={m.layers?.host?.resolution ?? undefined}
            />
            <Def
              label="Network protocols"
              value={m.layers?.network?.protocols?.join(", ")}
            />
          </Table.Tbody>
        </Table>
        {(m.layers?.network?.endpoints ?? []).length > 0 && (
          <>
            <Text size="sm" fw={500} mt="xs">
              Network endpoints
            </Text>
            <List size="sm" spacing={2}>
              {m.layers!.network!.endpoints!.map((ep) => (
                <List.Item key={ep.url}>
                  <Code>{ep.url}</Code>{" "}
                  <Badge
                    size="xs"
                    variant="light"
                    color={ep.status === "live" ? "teal" : "red"}
                  >
                    {ep.status}
                  </Badge>{" "}
                  <Text span size="xs" c="dimmed">
                    {ep.handling}
                  </Text>
                </List.Item>
              ))}
            </List>
          </>
        )}
      </Card>

      {/* --- Runbook: ordered env-construction steps + flags + verify ---------- */}
      <Card withBorder>
        <Text fw={600} mb="xs">
          Runbook{rb.title ? ` — ${rb.title}` : ""}
        </Text>
        {(rb.steps ?? []).length === 0 ? (
          <Text c="dimmed" size="sm">
            No steps.
          </Text>
        ) : (
          <List type="ordered" spacing="xs" size="sm">
            {rb.steps!.map((s, i) => (
              <List.Item key={i}>
                <Group gap={6} wrap="nowrap" align="baseline">
                  <LayerBadge layer={s.layer} />
                  <div>
                    <Text size="sm">{s.text}</Text>
                    {s.note && (
                      <Text size="xs" c="dimmed">
                        {s.note}
                      </Text>
                    )}
                  </div>
                </Group>
              </List.Item>
            ))}
          </List>
        )}
        {(rb.flags ?? []).length > 0 && (
          <Alert
            color="orange"
            variant="light"
            mt="sm"
            title="Flags — needs execution in the workbench"
          >
            <Stack gap={4}>
              {rb.flags!.map((f, i) => (
                <Group key={i} gap={6} wrap="nowrap" align="baseline">
                  <LayerBadge layer={f.layer} />
                  <Text size="sm">
                    {f.text}
                    {f.patch_art && (
                      <Badge size="xs" color="red" ml={6}>
                        patch-art (last resort)
                      </Badge>
                    )}
                    {f.rationale && (
                      <Text span size="xs" c="dimmed">
                        {" "}
                        — {f.rationale}
                      </Text>
                    )}
                  </Text>
                </Group>
              ))}
            </Stack>
          </Alert>
        )}
        {(rb.verify ?? []).length > 0 && (
          <>
            <Text size="sm" fw={500} mt="sm">
              Verify (run-and-observe)
            </Text>
            <List size="sm" spacing={2}>
              {rb.verify!.map((v, i) => (
                <List.Item key={i}>
                  <LayerBadge layer={v.layer} /> {v.text}
                  {v.fidelity && (
                    <Badge size="xs" color="grape" variant="light" ml={6}>
                      fidelity
                    </Badge>
                  )}
                </List.Item>
              ))}
            </List>
          </>
        )}
      </Card>

      {/* --- Suggestions: base VM + tool set ---------------------------------- */}
      <Card withBorder>
        <Text fw={600} mb="xs">
          Suggestions
        </Text>
        {sug.suggested_base_vm?.pick ? (
          <Stack gap={4}>
            <Group gap="xs">
              <Text size="sm">Base VM:</Text>
              <Badge color="blue">{sug.suggested_base_vm.pick}</Badge>
              {(report.catalog_matches ?? []).map((b) => (
                <Badge key={b} variant="light" color="teal">
                  catalog: {b}
                </Badge>
              ))}
            </Group>
            {report.catalog_note && (
              <Text size="xs" c="orange">
                {report.catalog_note}
              </Text>
            )}
            {(sug.suggested_base_vm.alternatives ?? []).length > 0 && (
              <Text size="xs" c="dimmed">
                Alternatives: {sug.suggested_base_vm.alternatives!.join(", ")}
              </Text>
            )}
            {sug.suggested_base_vm.rationale && (
              <Text size="xs" c="dimmed">
                {sug.suggested_base_vm.rationale}
              </Text>
            )}
          </Stack>
        ) : (
          <Text c="dimmed" size="sm">
            No base-VM suggestion.
          </Text>
        )}
        {(sug.suggested_tools ?? []).length > 0 && (
          <>
            <Text size="sm" fw={500} mt="sm">
              Runtimes / tools
            </Text>
            <List size="sm" spacing={2}>
              {sug.suggested_tools!.map((t) => (
                <List.Item key={t.tool_id}>
                  <Code>{t.tool_id}</Code>
                  {t.why && (
                    <Text span size="xs" c="dimmed">
                      {" "}
                      — {t.why}
                    </Text>
                  )}
                  {t.match && (
                    <Badge size="xs" variant="light" ml={6}>
                      {t.match}
                    </Badge>
                  )}
                </List.Item>
              ))}
            </List>
            <Text size="xs" c="dimmed" mt={4}>
              Resolve these onto the drive in the Helpers tab.
            </Text>
          </>
        )}
      </Card>

      {/* --- KB docs: rendered markdown off the drive -------------------------- */}
      {report.kb_docs.length > 0 && <KbDocs pid={pid} names={report.kb_docs} />}

      <ManifestJson m={m} />
    </Stack>
  );
}

function KbDocs({ pid, names }: { pid: string; names: string[] }) {
  const [doc, setDoc] = useState(names[0]);
  const kb = useKbDoc(pid, doc);
  return (
    <Card withBorder>
      <Text fw={600} mb="xs">
        Knowledge base
      </Text>
      <SegmentedControl
        size="xs"
        value={doc}
        onChange={setDoc}
        data={names.map((n) => ({ value: n, label: n.replace(/\.md$/, "") }))}
        mb="sm"
      />
      {kb.isLoading ? (
        <Loader size="sm" />
      ) : kb.data ? (
        <Markdown text={kb.data} />
      ) : null}
    </Card>
  );
}

function ManifestJson({ m }: { m: AnalysisManifest }) {
  const [open, setOpen] = useState(false);
  return (
    <Card withBorder>
      <Group justify="space-between">
        <Text fw={600}>Raw manifest</Text>
        <Button
          size="compact-xs"
          variant="subtle"
          onClick={() => setOpen((v) => !v)}
        >
          {open ? "Hide" : "Show"}
        </Button>
      </Group>
      {open && (
        <ScrollArea.Autosize mah={360} mt="xs">
          <Code block>{JSON.stringify(m, null, 2)}</Code>
        </ScrollArea.Autosize>
      )}
    </Card>
  );
}
