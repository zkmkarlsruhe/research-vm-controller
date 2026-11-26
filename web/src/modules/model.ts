// Shared view models. These mirror the backend pydantic responses; for a fully
// DRY model run `npm run gen` and import from src/api/model instead.

export interface Project {
  id: string;
  instances: number;
}

export interface Instance {
  id: string;
  name?: string | null; // friendly display name (UI label); id stays the stable internal id
  project: string;
  base: string;
  domain: string;
  state: string;
  vnc: string | null;
  capturing: boolean;
  created_at?: string | null;
  // research/32: per-guest-OS capability gating. `os` is the catalog label;
  // `capabilities` is the resolved set (OS module ∩ agent presence); `log_sources`
  // is the log-viewer's source list for this OS (host sources always; guest
  // sources — agentbox / win:* / journald — only when the OS supports them).
  os?: string;
  guest_os?: string;
  capabilities?: string[];
  log_sources?: string[];
  // in-guest agent heartbeat verdict; null while stopped, agentless or not yet polled
  agent?: "ok" | "slow" | "unreachable" | null;
  work?: {
    alive: boolean | null;
    reason: string;
    counter: string | null;
    missing: string[];
    checked_at: number | null;
  } | null;
}

// One instance capability ("agent", "set_resolution", ...). Mirrors the backend
// vmctl_core.guestos.Capability enum values. Kept as a string union so adding a
// backend capability does not force a frontend type change (registry-driven).
export type Capability =
  | "agent"
  | "read_logs"
  | "read_event_log"
  | "install_ca"
  | "install_ca_browser"
  | "cert_profile"
  | "provision_drivers"
  | "configure_proxy"
  | "configure_browser"
  | "handle_dialogs"
  | "audio_setup"
  | "datalink_mount"
  | "set_resolution"
  | "make_golden";

export interface BaseImage {
  id: string;
  kind?: "golden" | "work";
  artwork?: string | null;
  name?: string | null;
  os: string;
  agent: boolean;
  notes?: string | null;
}

// Guest-OS taxonomy for tool compatibility — mirrors vmctl_core.tools.OS_TAXONOMY
// and the base-image catalog's `os` labels, so a tool's os_compat matches a base's os.
export const OS_TAXONOMY = [
  "windows-9x",
  "windows-2000",
  "windows-xp",
  "windows-7",
  "windows-8",
  "linux",
  "mac-os-9",
  "mac-os-x",
  "any",
] as const;

export type OsTag = (typeof OS_TAXONOMY)[number];

// One entry in a tool's append-only provenance log.
export interface ToolHistoryEvent {
  ts: string;
  who: string;
  action: string; // catalogued | edited | reverified | note | …
  note?: string;
  [k: string]: unknown; // extra per-action keys (download_url, found_by, …)
}

export interface Tool {
  id: string;
  name: string;
  os: string; // legacy single label (winxp | win98 | ...)
  runtime: string;
  version: string;
  variant: string;
  kind: string;
  stage: string;
  size: number;
  present: boolean;
  license: string;
  source: string;
  notes: string;
  os_compat: string[]; // guest OSes this works on (OS_TAXONOMY); [] = unclassified
  sha256?: string;
  path?: string;
  // provenance: where it came from, who found it, the verification proof + log
  source_page?: string;
  download_url?: string;
  found_by?: string;
  found_via?: string;
  added_by?: string;
  added_at?: string;
  verified?: boolean;
  verified_at?: string;
  verify_evidence?: string;
  history?: ToolHistoryEvent[];
  // enrichment first-slice (research/65)
  category?: string;
  tool_class?: string;
  vendor?: string;
  browser_integration?: string;
  install_mode?: string;
  scan_status?: string;
  network_required?: boolean;
  description_short?: string;
  enrichment_status?: string;
  handles_mime?: string[];
  handles_ext?: string[];
  implements_spec?: string[];
  requires_browser?: string[];
  known_cves?: string[];
  relations?: ToolRelation[];
}

export interface ToolRelation {
  rel: string; // supersedes | superseded_by | alternative_to | depends_on | …
  target_id?: string;
  target_name?: string;
  note?: string;
}

// Server-derived digest (read-only) the AI reads first; from GET /api/v1/tools/{id}.
export interface ToolCard {
  what: string;
  vendor: string;
  runs_content: string[];
  for_extensions: string[];
  implements: string[];
  needs_os: string[];
  needs_browser: string[];
  integration: string;
  deploy: string;
  gotchas: string[];
  verified: boolean;
  completeness: number;
}

// GET /api/v1/tools/{id} returns the full Tool plus these computed views.
export interface ToolDetail extends Tool {
  tool_card: ToolCard;
  completeness: number;
  needs_enrichment: string[];
}

// Controlled vocabularies — mirror vmctl_core.tools (seed the enrich dropdowns).
export const TOOL_CATEGORIES = [
  "flash-player",
  "java-runtime",
  "quicktime-media",
  "shockwave-director",
  "vrml-3d-viewer",
  "svg-viewer",
  "silverlight-runtime",
  "realmedia-codec",
  "audio-music-engine",
  "authorware-player",
  "pulse3d-viewer",
  "video-codec-pack",
  "virtio-driver",
  "system-component",
] as const;
export const TOOL_CLASSES = [
  "browser-plugin",
  "standalone-runtime",
  "codec-pack",
  "driver",
  "system-component",
] as const;
export const BROWSER_INTEGRATIONS = [
  "npapi",
  "activex",
  "ppapi",
  "standalone",
  "activex+npapi",
] as const;
export const INSTALL_MODES = [
  "interactive",
  "silent-supported",
  "network-bootstrap",
] as const;
export const SCAN_STATUSES = ["clean", "flagged", "unscanned"] as const;
export const ENRICHMENT_STATUSES = [
  "stub",
  "draft",
  "reviewed",
  "published",
] as const;

// --- fakeCD: an ISO baked from selected tools, insertable as a CD ---
export interface FakeCdContent {
  tool_id: string;
  name: string;
  file: string;
  size: number;
}
export interface FakeCd {
  name: string; // the .iso filename (also the insert ref)
  size: number;
  tool_ids: string[];
  contents: FakeCdContent[];
  built_at: string | null;
  built_by: string | null;
}

export interface Settings {
  memory_mb: number;
  vcpus: number;
  autostart: boolean;
  state: string;
  persistent: boolean;
}

// Friendly VM hardware form (parsed from the domain XML) — see HardwareCard.
export interface Hardware {
  memory_mb: number;
  vcpus: number;
  display_model: string; // qxl | vga | cirrus | virtio
  video_ram_kib: number;
  net_model: string; // rtl8139 | e1000 | pcnet | ne2k_pci | virtio | none
  sound_model: string; // none | ac97 | ich6 | sb16 | es1370 | pcspk
  boot: string; // hd | cdrom
  usb_tablet: boolean;
  autostart: boolean;
  machine: string; // pc-i440fx | q35
}

export interface SetHardwareResult {
  applied: string[];
  deferred: string[];
  shutdown_required: boolean;
  running: boolean;
  note: string;
  hardware: Hardware;
}

export interface Packet {
  no: string;
  time: string;
  src: string;
  dst: string;
  proto: string;
  len: string;
  info: string;
}

export interface CaptureStatus {
  capturing: boolean;
  pcap: string | null;
  size_bytes: number;
}

// --- capture_summary digest (research/31): "what does this artwork reach?" ---
export interface CaptureHttp {
  host: string;
  method: string;
  path: string;
  status: number | string | null;
  type: string;
  redirect: string | null;
}
export interface CaptureDns {
  name: string;
  answers: string[];
}
export interface CaptureConv {
  peer: string;
  port: number;
  bytes: number;
  frames: number;
  local: string;
}
export interface CaptureSummary {
  http: CaptureHttp[];
  transactions?: CaptureTxn[]; // properly-bound req<->resp (also via /transactions)
  dns: CaptureDns[];
  tls_sni: string[];
  other: CaptureConv[];
  conversations: CaptureConv[];
  counts: Record<string, number>;
  pcap: string | null;
}

// --- bound HTTP transactions (req<->resp via tshark http.request_in) ----------
export interface CaptureArchive {
  timestamp?: string; // e.g. wayback X-Wayback-Timestamp (yyyymmddHHMMSS)
  url?: string; // original archived URL
  cache?: string; // X-Cache value if present
}
export interface CaptureTxnRequest {
  frame: number | string;
  method: string;
  host: string;
  path: string;
  url: string;
  headers: string[];
  dst?: string;
  stream?: string;
}
export interface CaptureBodyPreview {
  bytes: number;
  text: string | null;
  truncated: boolean;
  binary: boolean;
}
export interface CaptureTxnResponse {
  frame: number | string;
  status: number | string | null;
  reason: string | null;
  content_type: string;
  length: number | null;
  location: string | null;
  headers: string[];
  archived: CaptureArchive | null;
  body_preview?: CaptureBodyPreview;
}
export interface CaptureTxnTiming {
  request_ts: number | null;
  response_ts: number | null;
  elapsed_ms: number | null;
}
export interface CaptureTxn {
  request: CaptureTxnRequest;
  response: CaptureTxnResponse | null;
  timing: CaptureTxnTiming;
  archived: boolean;
}
export interface CaptureTransactions {
  transactions: CaptureTxn[];
  pcap: string | null;
}

export interface Plugin {
  id: string;
  name: string;
  version?: string;
}

export interface VncInfo {
  port: number;
  path: string; // Traefik /websockify path incl. the per-session random token (security/47 C4)
  token?: string; // the per-session random screen token (not the instance id)
}

export interface Resolutions {
  resolutions: [number, number][];
  current: [number, number] | null;
  bpp?: number | null;
}

export type PowerActionName =
  | "start"
  | "stop"
  | "shutdown"
  | "restart"
  | "reset";

export type Role = "researcher" | "admin" | "owner";

export interface User {
  username: string;
  groups: string[];
  role: Role;
}

export interface ProjectDetail {
  id: string;
  groups: string[];
  notes: string;
  instances: Instance[];
}

// --- per-project file uploads (research task 13) ---
export interface Upload {
  id: string;
  name: string;
  size: number;
  sha256: string;
  uploaded_at: string;
  by: string;
}

// --- host<->guest data-link (CD hack) ---
export interface DataLinkEntry {
  name: string;
  size: number;
  sha256: string;
  modified_at: string;
  source: "host" | "guest";
}

export interface DataLinkStatus {
  files: number;
  bytes: number;
  iso_built: boolean;
  iso_built_at: string | null;
  stale: boolean;
}

export interface DataLink {
  files: DataLinkEntry[];
  status: DataLinkStatus;
}

// --- unified file portal (research/69) — one view over uploads+datalink+artwork ---
export type FileSource = "upload" | "datalink" | "artwork";

export interface ProjectFile {
  source: FileSource;
  key: string; // upload id, or datalink/artwork name
  name: string;
  size: number;
  sha256: string | null;
  modified_at: string | null;
  by?: string; // uploads only
  origin?: "host" | "guest"; // datalink provenance only
}

export interface ProjectFiles {
  files: ProjectFile[];
}

// --- AI chat (OWUI engine, proxied via the controller) ---
export interface ChatMessage {
  role: "user" | "assistant" | "system";
  content: string;
}

// OWUI's model entries vary; we only rely on id (+ name when present).
export interface ChatModel {
  id: string;
  name?: string;
}

export interface ChatReply {
  reply: string;
  configured: boolean;
}

// --- persisted chats (real OWUI chat objects) — research/27 ---
export interface ChatSummary {
  id: string;
  title: string;
  updated_at?: number | null;
}

export interface ChatDetail {
  id: string;
  title: string;
  messages: ChatMessage[];
}

export interface NewChatReply {
  id: string;
  title: string;
}

export interface ChatTurnReply {
  reply: string;
  configured: boolean;
  chat_id: string;
}

// --- bug reports ("Report a problem", research/35 v1) ---
export interface BugTrailEntry {
  t: number;
  kind: "route" | "action" | "api" | "error";
  label: string;
  detail?: Record<string, unknown>;
}

// Lightweight index row (admin list view)
export interface BugReportSummary {
  id: string;
  created_at: string;
  by: string;
  role: string;
  project: string | null;
  instance: string | null;
  route: string | null;
  title: string;
  has_screenshot: boolean;
  trail_len: number;
  chat_len: number;
}

export interface BugReportContext {
  user: string;
  role: string;
  groups: string[];
  project: string | null;
  instance: string | null;
  route: string;
  app_version: string;
  client_ts: string;
  server_ts: string;
}

export interface BugLogSection {
  name: string;
  text: string;
}
export interface BugLogSource {
  source: string;
  domain?: string;
  project?: string;
  logs?: BugLogSection[];
  error?: string;
}
export interface BugBackend {
  captured_at: string;
  instance: string | null;
  project: string | null;
  instance_state?: Record<string, unknown>;
  logs?: Record<string, BugLogSource>;
  screenshot_error?: string;
  error?: string;
}

// Full bundle (admin detail view)
export interface BugReport {
  id: string;
  created_at: string;
  title: string;
  note: string;
  context: BugReportContext;
  trail: BugTrailEntry[];
  chat: ChatMessage[];
  client_errors: Record<string, unknown>[];
  backend: BugBackend | null;
  screenshot: string | null;
}

export interface BugReportFiled {
  id: string;
  created_at: string;
}
