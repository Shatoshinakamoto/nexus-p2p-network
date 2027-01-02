/**
 * ipc.ts -- one typed wrapper per Rust command of the desktop app (src-tauri/src/main.rs).
 *
 * Purpose: the React views call these functions instead of `invoke` with loose strings, so a command name or argument
 * name cannot be mistyped in a view. The Rust core is the authority: it checks every argument against its allow-lists
 * before anything runs (CWE-20, ASVS V5.1), so nothing here is a security check.
 * Trust boundary: the webview and the Rust core (Tauri IPC, limited by capabilities/default.json to these commands).
 * Security: no secret ever comes back through these calls. The join file's token and new API keys stay in Rust and in
 * owner-only files (CWE-522, CWE-532); errors from Rust name the problem, never a secret.
 * The host that runs the commands is set in host.ts: Tauri in the desktop app, the caller's own in the page package.
 * Dependencies: none (host-tauri.ts has the Tauri ones).
 */
import { hostCall } from "./host.ts";
import type { Facts, RequestDto, Value } from "./model.ts";
import type { RunResult } from "./view.ts";
import type {
  CanaryProbeRequestWire,
  GatewayHttpReply,
  OpenLifeEvalRequestWire,
  ResidencyHhiRequestWire,
  WaitDagCheckpointFileReply,
  WaitDagSnapshotWire,
} from "./waitDagGateway.ts";

/** The outcome of one command: its value, or the error text from Rust. */
export type Outcome<T> = { ok: true; value: T } | { ok: false; error: string };

/** Runs one command and turns a thrown error into an Outcome, so views never see an unhandled rejection. */
async function call<T>(cmd: string, args: Record<string, unknown>, onLine?: (line: string) => void): Promise<Outcome<T>> {
  try {
    return { ok: true, value: (await hostCall(cmd, args, onLine)) as T };
  } catch (e) {
    return { ok: false, error: String(e) };
  }
}

/** `docker`: the container engine's version; `engine`: "Docker" or "Podman", the one that answered (null when none). */
export interface HostReport { docker: string | null; engine?: string | null; ollama: string | null }
export interface CurrentSetup { role: string; values: Record<string, Value> }
export interface IssuedJoin { gateway_id: string; gateway_url: string; expires: string; path: string }
export interface AttachedNode {
  peer_id: string; node_name: string; routed: boolean; approved: boolean | null;
  claimed: { vram_gb: number; ram_gb: number; cpu_cores: number }; models: string[]; last_seen_s: number;
}
export interface NodeList { approval_required: boolean; nodes: AttachedNode[] }
export interface KeyRow { id: string; name: string; role: string; monthly_cap: number | null; min_trust: string; total_tokens: number; requests: number }

/** Where the setup files the app carries go: the default data folder, the one in use, and the bundle's size and id. */
export interface SetupFolderInfo { default_root: string; root: string; chosen: boolean; files: number; bundle_id: string }
/** Docker's or Podman's version, the engine that answered, and Ollama's version or null (main.rs `check_host`). */
export const checkHost = () => call<HostReport>("check_host", {});
/**
 * This computer's memory, cores, free disk, virtualization and GPUs (main.rs `hardware_facts`, core hardware.rs), for
 * greying out setup choices it cannot run. Read once per setup folder; refresh reads again (Check again).
 */
export const hardwareFacts = (dir: string, refresh = false) => call<Facts>("hardware_facts", { dir, refresh });
/** What writing the setup files did (bundle.rs): the setup folder to use, counts, and edited files kept aside. */
export interface InstallReport {
  root: string; setup_dir: string; bundle_id: string; first_run: boolean;
  written: number; unchanged: number; removed: number; kept_local: string[];
}
/** Where the setup files go, without writing anything. */
export const setupFolderInfo = () => call<SetupFolderInfo>("setup_folder_info", {});
/**
 * Writes or updates the setup files the app carries: in the folder in use (root null), in a folder the person chose
 * (root set; remembered), or back in the default folder (useDefault). Keys, certificates and .env are never rewritten.
 */
export const prepareSetup = (root: string | null, useDefault = false) => call<InstallReport>("prepare_setup", { root, useDefault });
/** The system's own folder picker (run in Rust); null when the person cancelled. */
export const pickFolder = (title: string) => call<string | null>("pick_folder", { title });
/** The kinds of file the system's file window can ask for (allow-listed again in Rust, file_filter). */
export type FileKind = "join" | "key" | "fedtoken" | "gguf" | "cert" | "any";
/** The system's window for an existing file; null when the person cancelled. Only the path comes back, never contents. */
export const pickFile = (kind: FileKind, title: string) => call<string | null>("pick_file", { kind, title });
/** The system's window for a new file's name; null when cancelled. Nothing is written here. */
export const pickSaveFile = (kind: FileKind, title: string, name: string) => call<string | null>("pick_save_file", { kind, title, name });
/** One folder of the file tool for AI apps (core files_mcp.rs). Rust checks every value. */
export interface FolderRule {
  path: string; recursive: boolean; mode: "read_only" | "read_write" | "write_only" | "denied"; allow_hidden: boolean; max_file_bytes: number;
}
export interface FileToolSettings { enabled: boolean; rules: FolderRule[] }
export interface FileTool {
  settings: FileToolSettings;
  /** Set when the saved settings can't be used; the tool then refuses everything. */
  error: string | null;
  command: string; args: string[];
  calls: { time: number; tool: string; result: string; path: string }[];
}
/** Reads the folder rules, the start command and the last calls. */
export const fileTool = () => call<FileTool>("file_tool", {});
/** Checks and saves the folder rules; answers with what was saved. */
export const fileToolSave = (settings: FileToolSettings) => call<FileToolSettings>("file_tool_save", { settings });
/** One "Turn on virtualization" step (virt.rs): done is true, false, or null when unknown. */
export interface VirtStep { title: string; detail: string; action: string | null; done: boolean | null }
export interface VirtReport { os: string; unsupported: boolean; steps: VirtStep[] }
/** The steps this computer needs before the Windows VM can run. */
export const virtCheck = () => call<VirtReport>("virt_check", {});
/** Runs one allow-listed fix (Rust checks the name); elevation only through UAC or polkit. */
export const virtFix = (action: string) => call<string>("virt_fix", { action });
/** Reads deploy/volunteer/options.json from the setup folder (checked in Rust). */
export const loadOptions = (dir: string) => call<string>("load_options", { dir });
/** An existing setup's role and choices, read back from its .env, or null for a new folder. */
export const currentSetup = (dir: string) => call<CurrentSetup | null>("current_setup", { dir });
/** Ollama's state for the Setup page: whether it answers, its version, the OS, whether the app can install it, and the official page. */
export interface OllamaStatus { os: string; installed: boolean; version: string | null; can_install: boolean; download_url: string }
/** Ollama's state on this computer (host::ollama_version, loopback only). */
export const ollamaStatus = () => call<OllamaStatus>("ollama_status", {});
/** Downloads the pinned Ollama installer for this computer, checks its SHA-256, and runs it. No person input. */
export const ollamaInstall = () => call<string>("ollama_install", {});
/** The setup argument list the request would run (no token in it; the token goes on standard input). */
export const previewCommand = (dir: string, request: RequestDto) => call<string[]>("preview_command", { dir, request });
/** Imports a join file; the token is kept in Rust and only non-secret fields come back. */
export const importJoin = (path: string) => call<Record<string, Value>>("import_join", { path });
/** Writes a join file for a volunteer (owner-only), valid for `hours`. `slot` (Dev-Orchestrator only, ADR-039 M4)
 * writes a slot invitation without the enrollment token; the node is measured instead of trusted. */
export const issueJoin = (dir: string, hours: number, path: string, slot = false) =>
  call<IssuedJoin>("issue_join", { dir, hours, path, slot });
/** One slot node on a Dev-Orchestrator's board. Names, pools and reasons are other people's claims, cleaned and cut
 * in Rust; shown as React text only (CWE-79). */
export interface SlotNode {
  peer_id: string; node_name_claimed: string; state: string; pool: string; tools: string[]; claimed_pool: string;
  claimed_params_b: number; claimed_tools: string[]; measured_params_b: number; since: string; last_work: string;
}
/** A Dev-Orchestrator's slot board (GET /v1/admin/orchestrator/slots, read-only). */
export interface SlotBoard {
  caps: Record<string, number>; used: Record<string, number>; open_slots: Record<string, number>; nodes: SlotNode[];
  recent: { at: string; peer_id: string; reason: string }[]; blocked_keys: number;
  /** Blocked keys, newest first; `until` "" = until the owner lifts it. Empty from older gateways. */
  blocked: { peer_id: string; reason: string; at: string; until: string }[];
}
/** Reads the slot board of this setup's Dev-Orchestrator. A plain gateway answers with an error. */
export const slotBoard = (dir: string) => call<SlotBoard>("slot_board", { dir });

/** One gateway a connectivity service carried (relay) or introduced (rendezvous). Counts only, never addresses. */
export interface ServiceGateway { gateway: string; ok: number; refused: number; failed: number; bytes_up: number; bytes_down: number; last: string }
/** One service's counters since the gateway started (GET /v1/admin/reach/stats, ADR-026 5b). */
export interface ServiceStats {
  url: string; registered: number; max_gateways: number; events: Record<string, number>; quota_hits: number;
  bytes_up: number; bytes_down: number; gateways_seen: number; gateways: ServiceGateway[];
}
/** Operator statistics; a service is null when the gateway does not run it. */
export interface ReachOpStats {
  since: string; relay_offer: ServiceStats | null; rendezvous: ServiceStats | null;
  /** PRC-B-38: GATEWAY_REACH_MODE (auto | public | off; empty from older gateways) and the setting names it turned off. */
  mode: string; mode_off: string[];
}
export const reachOpStats = (dir: string) => call<ReachOpStats>("reach_op_stats", { dir });
/** Lift a key's block or free a slot node's place (the peer id is checked again in Rust; admin key stays there). */
export const slotAction = (dir: string, peerId: string, action: "unblock" | "release") =>
  call<null>("slot_action", { dir, peerId, action });
/** One board in the list (GET /v1/admin/fabric/boards). Text is cleaned and cut in Rust; shown as React text only. */
export interface BoardSummary { name: string; shared: boolean; tasks: number; updated: number; last_sync: number; remote: boolean }
/** One board's live tasks: field name to value, `id` always present. Board text may come from other gateways and from
 * models' foreman grants: untrusted, shown as text only (CWE-79, OWASP LLM01). */
export interface FabricBoard {
  name: string; shared: boolean; updated: number; last_sync: number; remote: boolean; digest: string;
  tasks: Record<string, string>[];
}
/** The board list with the switch and sync counters, plus one board when a name was given. */
export interface BoardsView {
  list: { boards: BoardSummary[]; status: { mode: string; writer: string; syncs: number; refusals: number } };
  board: FabricBoard | null;
}
/** Reads this setup's gateway task boards (NR-11), read-only; `name` "" reads the list only. */
export const fabricBoards = (dir: string, name = "") => call<BoardsView>("fabric_boards", { dir, name });
/** The nodes attached to this setup's gateway. */
export const listNodes = (dir: string) => call<NodeList>("nodes", { dir });
/** Approves or revokes one node, with an optional trust level for approvals. */
export const setApproval = (dir: string, peerId: string, approve: boolean, trust: string) =>
  call<null>("set_approval", { dir, peerId, approve, trust });
/** One target of a model pull: `peer:<id>` or `local`, and a short error code when it failed. */
export interface PullTarget { target: string; ok: boolean; error: string }
/** A model pull's answer: success, partial or failed, with every target. */
export interface Pulled { status: "success" | "partial" | "failed"; model: string; digest: string; results: PullTarget[] }
/** Loads a model on chosen attached nodes (and the gateway's own Ollama when `local`); can take many minutes. */
export const pullModel = (dir: string, model: string, digest: string, peerIds: string[], local: boolean) =>
  call<Pulled>("pull_model", { dir, model, digest, peerIds, local });
/** The gateway's API keys with this month's use. */
export const listKeys = (dir: string) => call<KeyRow[]>("keys", { dir });
/** Makes a user key and writes it to `path` (owner-only); the key itself never comes back. */
export const createKey = (dir: string, name: string, cap: number | null, trust: string, path: string) =>
  call<KeyRow>("create_key", { dir, name, cap, trust, path });
/** Deletes one user key. */
export const deleteKey = (dir: string, id: string) => call<null>("delete_key", { dir, id });
/** Changes a user key's monthly cap (null: the gateway's default) and lowest node trust ("" for the default). */
export const updateKey = (dir: string, id: string, cap: number | null, trust: string) =>
  call<null>("update_key", { dir, id, cap, trust });
/** Container status of this setup. */
export const status = (dir: string) => call<RunResult>("status", { dir });
/** Starts or stops this setup's containers. */
/**
 * Starts or stops this setup's containers; `onLine` gets each output line as Docker prints it (masked in Rust).
 * Security: lines are shown as React text only (CWE-79); the caller keeps a bounded number (CWE-400).
 */
export function compose(dir: string, action: "start" | "stop", onLine: (line: string) => void): Promise<Outcome<RunResult>> {
  return call<RunResult>("compose", { dir, action }, onLine);
}

/** One container of this setup (`docker compose ps`), names allow-listed in Rust. */
export interface ContainerRow { service: string; state: string; status: string; health: string; image: string }
/** One event from a connectivity agent's log (masked in Rust). */
export interface ReachEvent { at: string; ok: boolean; detail: string }
/** What a connectivity agent reports (ADR-026 phase 5). */
export interface AgentStatus {
  lines: number; relay: ReachEvent | null; rendezvous: { n: number; last: ReachEvent }[];
  punch_ok: number; punch_failed: number; last_punch: ReachEvent | null; direct: number; relayed: number;
  portmap: ReachEvent | null; path: string;
  /** Node side, per gateway reached (phase 5b), at most 32; ids checked as 40-hex in Rust. */
  links: ReachLink[];
}
/** One link from this node to a gateway (phase 5b): path, round trip, bytes, since when, last upgrade attempt. */
export interface ReachLink {
  gateway: string; path: string; direct: number; relayed: number; failed: number; bytes_up: number; bytes_down: number;
  rtt_ms: number | null; since: string; last_upgrade: ReachEvent | null;
  /** PRC-B-38: the latest direct connection went to a LAN address (dialer net=lan). */
  lan: boolean;
}
export interface ReachSetup {
  gateway_relay: string; gateway_rendezvous: string[]; reach_name: string; node_relays: string[]; node_rendezvous: string[]; image: string;
  /** The setup's own STUN servers (P2P_REACH_STUN_SERVERS, ADR-032 phase 1). */
  stun: string[];
  /** Where stun came from (P2P_REACH_STUN_MODE, ADR-037): public, custom, off, or "" for an older setup. */
  stun_mode: string;
  /** Volunteer relay offer (setup.sh --offer-relay): published port, 0 = none; and its public name. */
  relay_offer_port: number; relay_offer_name: string;
}
/** The volunteer relay this setup offers (reach-relay log, counts only; url checked as a pinned URL in Rust). */
export interface RelayOfferStatus {
  lines: number; url: string; gateways: number; registered: number; register_refused: number;
  dials_ok: number; dials_refused: number; dials_failed: number; bytes_up: number; bytes_down: number;
  punches_ok: number; punches_failed: number; last_problem: ReachEvent | null;
  /** ADR-026 5b: requests refused at a limit, and the busiest gateways by bytes (at most 20). */
  quota_hits: number; top: { gateway: string; dials_ok: number; bytes_up: number; bytes_down: number }[];
}
export interface ReachStatus { setup: ReachSetup; stun: string[]; gateway: AgentStatus | null; node: AgentStatus | null; relay_offer: RelayOfferStatus | null }
export interface NatFamily { nat: string; mapped: string; servers: { server: string; answered: boolean; rtt_ms: number; error: string }[]; meaning: string }
export interface NatReport { ipv4: NatFamily; ipv6: NatFamily }
/** This setup's relays and rendezvous services, and what its connectivity agents report. Read-only. */
export const reachStatus = (dir: string) => call<ReachStatus>("reach_status", { dir });
/** Runs the NAT check through the reach image; `usepublic` also asks Google's and Cloudflare's STUN servers. */
export const natCheck = (dir: string, usePublic: boolean) => call<NatReport>("nat_check", { dir, public: usePublic });

/** One P2P-AI-Stuns server from the master's signed list (core master_list.rs; shape-checked there). */
export interface StunsServer { host: string; port: number; operator: "project" | "volunteer" | string }
/**
 * The master's P2P-AI-Stuns list (ADR-032 phase 5), verified in Rust under the pinned root key. `state`: dormant (no
 * master address in this release yet), opted_out (P2P_MASTER=off: nothing is fetched), ok, or error (fixed text).
 * `preset` is up to four host:port for the Setup page's STUN field.
 */
export interface MasterStuns { state: "dormant" | "opted_out" | "ok" | "error" | string; registry: string; servers: StunsServer[]; expires_at: number; error: string; preset: string }
export const masterStuns = (dir: string) => call<MasterStuns>("master_stuns", { dir });

/** This setup's containers. Read-only. */
export const containers = (dir: string) => call<ContainerRow[]>("containers", { dir });
/** The newest `lines` (10 to 2000) log lines of one service, timestamps on, masked in Rust. Read-only. */
export const containerLogs = (dir: string, service: string, lines: number) =>
  call<string>("container_logs", { dir, service, lines });
/**
 * Streams one service's log as it grows: the newest 200 lines, then each new line to `onLine` (masked and bounded in
 * Rust). One stream at a time; it stops on `stopLogs`, a new `followLogs`, the container's end or after 30 minutes.
 */
export function followLogs(dir: string, service: string, onLine: (line: string) => void): Promise<Outcome<number>> {
  return call<number>("follow_logs", { dir, service }, onLine);
}
/** Stops the running log stream, if any. */
export const stopLogs = () => call<null>("stop_logs", {});

export interface StatusNode { name: string; kind: string; trust: string; online: boolean; inflight: number; models: string[]; last_seen_s: number; state: string; cluster: string }
export interface ModelUse { model: string; tokens: number }
export interface UsageHour { start: number; tokens: number; requests: number }
export interface Overview {
  version: string; routing_mode: string; uptime_s: number; nodes: StatusNode[];
  hours: UsageHour[]; top_models: ModelUse[]; top_keys: { key_id: string; tokens: number }[]; replica_only: boolean;
}
export interface JobRow {
  id: string; state: string; stage: string; progress: number; eta_s: number; tier: string; model: string;
  trust: string; owner_key_id: string; age_s: number;
}
export interface Jobs { jobs: JobRow[]; running: number; replica_only: boolean }
export interface AuditRow {
  at: number; kind: string; method: string; path: string; key_id: string; ip: string; status: number; subject: string; replica: string;
}
export interface Audit { events: AuditRow[]; replica_only: boolean }
/** The gateway at a glance (status, nodes, 24 hours of tokens). Read-only; the admin key stays in Rust. */
export const gatewayOverview = (dir: string) => call<Overview>("gateway_overview", { dir });
/** One key in the tokens-saved ledger (B4). `tool_output_tokens_saved_est` is bytes / 4, an estimate. */
export interface SavedKey { key_id: string; nexus_tokens_saved: number; tool_output_tokens_saved_est: number; tokens_saved: number }
/** The Usage page (B4, core usage.rs): this month's tokens over every key, a year of UTC days, the week's top models
 *  and the tokens-saved ledger. Tokens only, no prices. `cached_prompt_tokens` null = not measured yet. */
export interface Usage {
  month: { period: string; prompt_tokens: number; completion_tokens: number; requests: number; keys_used: number };
  cached_prompt_tokens: number | null;
  days: { start: number; tokens: number; requests: number }[];
  days_replica_only: boolean;
  saved: {
    period: string; nexus_tokens_saved: number; nexus_tokens_original: number; tool_output_bytes_saved: number;
    tool_output_tokens_saved_est: number; tokens_saved: number; top_keys: SavedKey[]; replica_only: boolean;
  };
  week_models: ModelUse[]; week_keys: { key_id: string; tokens: number }[];
}
/** Reads the Usage page (GET /v1/admin/usage/summary and the week's history). Read-only; the admin key stays in Rust. */
export const gatewayUsage = (dir: string) => call<Usage>("gateway_usage", { dir });

// ---- payment receipts (core payments.rs, P2P-NEXT-PAY-04) ----
export interface ReceiptRow {
  receipt_id: string; mode: string; provider: string; consumer: string; prompt_tokens: number; completion_tokens: number;
  credits_delta: number; crypto_micro_usd: number; chain: string; tx_hash: string;
}
export interface Payments {
  receipts: ReceiptRow[]; refused: number; held: number; prompt_tokens: number; completion_tokens: number;
  credits: number; crypto_micro_usd: number; chains: number;
}
/** Reads the signed receipts of this setup's gateway (GET /v1/p2p/ledger/dual), checked again in Rust. */
export const gatewayPayments = (dir: string) => call<Payments>("gateway_payments", { dir });

// ---- B4 agents matrix (core agents.rs): point coding-agent CLIs on this computer at a gateway. The key is written by
// Rust to an owner-only file and never comes back to the webview; the agents read it through a command at start.

/** One coding agent: whether it is on PATH (it is never run to find out), and the app's files for it. */
export interface AgentRow {
  id: string; label: string; dialect: string; installed: boolean; configured: boolean;
  gateway_url: string; model: string; effort: string; launch: string; files: string[];
}
export interface AgentsView { rows: AgentRow[]; key_saved: boolean; bin_dir: string; efforts: string[] }
/** `local_url` = this setup's own gateway (its CA is trusted only for that address), or null. */
export interface AgentsPage { view: AgentsView; local_url: string | null }
/** Reads the Coding agents page. Read-only. */
export const agentsView = (dir: string) => call<AgentsPage>("agents_view", { dir });
/** Writes one agent's settings or profile file and its launcher. Rust allow-lists every value. */
export const agentsApply = (dir: string, agent: string, url: string, model: string, effort: string, context: number) =>
  call<AgentRow>("agents_apply", { dir, agent, url, model, effort, context });
/** Deletes only the files the app wrote for this agent. */
export const agentsRemove = (agent: string) => call<null>("agents_remove", { agent });
/** Saves a key for the agents to the owner-only key file (never returned). */
export const agentsSaveKey = (key: string) => call<null>("agents_save_key", { key });
/** Deletes the saved key. */
export const agentsForgetKey = () => call<null>("agents_forget_key", {});
/** Makes a key named "coding agents" on this setup's own gateway and saves it, without showing it. */
export const agentsMakeKey = (dir: string) => call<null>("agents_make_key", { dir });
/** A node a rebalance moved to another cluster. */
export interface Moved { node: string; from: string; to: string }
/** Re-evaluates every node's cluster and prunes long-dead nodes (admin action, ported from the website). */
export const gatewayRebalance = (dir: string) => call<Moved[]>("gateway_rebalance", { dir });
/** Drains, quarantines or readies one node (admin action; Rust allow-lists both values). */
export const setNodeState = (dir: string, node: string, state: "draining" | "quarantined" | "ready") =>
  call<null>("set_node_state", { dir, node, state });
/** The gateway's newest jobs. Read-only. */
export const gatewayJobs = (dir: string) => call<Jobs>("gateway_jobs", { dir });
/** The gateway's admin audit log. Read-only. */
export const gatewayAudit = (dir: string) => call<Audit>("gateway_audit", { dir });

export interface ToolRow {
  tool: string; toolkit: string; kind: string; calls: number; ok: number; tool_errors: number; refused: number;
  approved: number; rejected: number; expired: number; avg_ms: number; max_ms: number; last_at: number;
}
export interface ToolCall { at: number; tool: string; outcome: string; ms: number; source: string }
export interface ToolStats { since: number; calls: number; tool_errors: number; refused: number; tools: ToolRow[]; recent: ToolCall[] }
/** The gateway's additive licence detection record (ADR-046). */
export interface LicenceDetection { id: string; ids: string[]; source: string; unknown: boolean; declared: string; reason: string }
export interface CatalogModel { name: string; digest: string; source: string; auto_provision: boolean; vram_gb: number;
  // Operator-declared licence id/SPDX expression (empty = undeclared) and the gateway's
  // fail-closed detection record (additive; absent on older gateways). */
  licence?: string; licence_detection?: LicenceDetection }
export interface ModelCatalog {
  enabled: boolean; auto_provision: boolean; models: CatalogModel[]; allowed_sources: string[];
  provisioning: { peer_id: string; model: string }[];
}
/** The gateway's toolkit call counters and newest calls (no arguments). Read-only. */
export const gatewayTools = (dir: string) => call<ToolStats>("gateway_tools", { dir });
/** The gateway's model catalog and pulls in progress. Read-only. */
export const gatewayModels = (dir: string) => call<ModelCatalog>("gateway_models", { dir });

// ---- R2 slice 3: more read-only gateway views (core insight.rs). Strings are bounded and cleaned in Rust.

/** One node the scheduler could use, with its score broken down. */
export interface Candidate {
  node: string; cluster: string; state: string; score: number; affinity: number; headroom: number; queue: number;
  speed: number; health: number; latency: number; resident: boolean; free_after_gb: number; inflight: number;
  tokens_per_s: number; evicts: string[];
}
/** The scheduler's explanation for one model. */
export interface Explain {
  model: string; need_gb: number; trust: string; candidates: Candidate[];
  excluded: { node: string; cluster: string; trust: string; reason: string }[]; order: string;
}
/** Asks which node the scheduler would use and why; a dry run. `trust` is "", private, trusted or public. */
export const gatewayExplain = (dir: string, model: string, trust: string) =>
  call<Explain>("gateway_explain", { dir, model, trust });

export interface MissionRow {
  id: string; kind: string; project_id: string; key_id: string; state: string; reason: string; goal: string; model: string;
  cycle: number; max_cycles: number; tokens: number; checks_passed: number; checks_total: number; tasks_done: number;
  tasks_total: number; waiting_approval: boolean; has_dossier: boolean; updated_at: number;
}
export interface Missions {
  enabled: boolean; disabled: boolean; states: { name: string; n: number }[]; cycles: number; tokens: number;
  tokens_today: number; tokens_per_day_cap: number; missions: MissionRow[];
}
export interface AgentRunRow {
  id: string; key_id: string; project_id: string; model: string; state: string; error: string; steps: number; max_steps: number;
  tool_calls: number; tokens: number; tools: string[]; waiting_tool: string; created_at: number; finished_at: number;
}
export interface AgentRuns { enabled: boolean; states: { name: string; n: number }[]; waiting_approval: number; runs: AgentRunRow[] }
/** Every key's agent runs, summaries only (no prompt, result or arguments). Read-only. */
export const gatewayAgentRuns = (dir: string) => call<AgentRuns>("gateway_agent_runs", { dir });

/** Every mission on the gateway. Read-only. */
export const gatewayMissions = (dir: string) => call<Missions>("gateway_missions", { dir });

/** What the admin can do to one mission; each is checked again in Rust. */
export type MissionAction = "pause" | "resume" | "stop";
/** Pauses, resumes or stops one mission (admin port step 4). */
export const missionAction = (dir: string, id: string, action: MissionAction) =>
  call<null>("mission_action", { dir, id, action });
export interface DossierCheck {
  id: string; passed: boolean; exit_code: number; timed_out: boolean; error: string; stdout: string; stderr: string; evidence_sha256: string;
}
/** An Autopilot mission's completion record; check output is other people's text, cut and cleaned in Rust. */
export interface Dossier {
  mission_id: string; goal: string; completed_at: number; project_version: number; source_manifest_sha256: string; cycles: number;
  tokens: number; tool_calls: number; escalations: number; events_head_sha256: string; verified_on: string; not_verified_on: string[];
  note: string; checks: DossierCheck[]; tasks: { title: string; state: string }[];
}
/** Reads a mission's completion dossier. Read-only. */
export const missionDossier = (dir: string, id: string) => call<Dossier>("mission_dossier", { dir, id });
/** A gateway-wide switch: every mission, or idle evaluations ("auto-train"). Both admin-only. */
export type ExperimentalSwitch = "missions" | "self_training";
/** Switches one on or off; answers how many missions were stopped. */
export const experimentalSwitch = (dir: string, what: ExperimentalSwitch, on: boolean) =>
  call<number>("experimental_switch", { dir, what, on });

/** This computer's own node, as its loopback status server reports it (redesign R3). */
export interface NodeStatus {
  peer_id: string; mode: string; registered: boolean; version: string; cpu_cores: number; ram_gb: number;
  gpus: { vendor: string; model: string; vram_gb: number; vram_free_gb: number; util_pct: number; temp_c: number }[];
  loaded: string[]; counters: { name: string; n: number }[]; active_jobs: number;
  /** ADR-039: "main-first", "parallel", or "" on an older node. */
  upstream_mode: string;
  /** The gateways and Dev-Orchestrators this node serves, main first. */
  upstreams: UpstreamRow[];
}
/** One upstream of this computer's node. kind is "gateway", "dev-orchestrator" or "unknown". */
export interface UpstreamRow {
  name: string; kind: string; gateway_id: string; online: boolean; running: number; queued: number; available: number;
  standby: boolean;
}
export interface LocalModel {
  name: string; size_bytes: number; digest: string; modified_at: string; family: string; parameter_size: string; quantization: string;
}
export interface NodeLocal {
  node: NodeStatus | null; node_error: string; served: string[]; models: LocalModel[];
  running: { name: string; size_bytes: number; vram_bytes: number; expires_at: string }[]; models_error: string;
}
/** Asks this setup's node container for its status and its Ollama's models. Read-only; parts fail on their own. */
export const localNode = (dir: string) => call<NodeLocal>("local_node", { dir });
/** One command the gateway sent this computer's node (NODE-SPEC 9.1). Metadata only, never contents. */
export interface ActivityRow {
  time: number; command: string; tool: string; path: string; workspace: string; model: string;
  outcome: "ok" | "refused" | "failed" | "forwarded" | "unknown"; code: string; ms: number;
}
export interface NodeActivity { rows: ActivityRow[]; total: number; error: string }
/** Asks this setup's node container for its activity list, newest first. Read-only. */
export const nodeActivity = (dir: string) => call<NodeActivity>("node_activity", { dir });

export interface SelfTraining {
  paused: boolean; eval_hours: number; in_flight: number; sent: number; completed: number; refused: number; timeouts: number;
  scores: { model: string; environment: string; trust: string; tasks: number; passed: number; pass_rate: number; last_at: number }[];
}
export interface Experimental {
  missions_available: boolean; autopilot_available: boolean; disabled: boolean; max_active: number; max_cycles: number;
  max_hours: number; tokens_per_day: number; self_training: SelfTraining | null;
}
/** The experimental features and their state. Read-only. */
export const gatewayExperimental = (dir: string) => call<Experimental>("gateway_experimental", { dir });

export interface MemberLink {
  state: string; hub_url: string; hub_id: string; member_id: string; in_flight: number; last_error: string;
  last_heartbeat_at: string; monthly_tokens: number; max_concurrent: number; prompt_tokens: number;
  completion_tokens: number; requests: number;
}
export interface HubMember {
  member_id: string; label: string; status: string; trust: string; connected: boolean; last_seen: string; cluster: string;
  entries: number; in_flight: number;
}
export interface Federation {
  member: MemberLink | null;
  hub: { hub_id: string; listen: string; pending: number; approved: number; revoked: number; connected: number; tokens: number; members: HubMember[] } | null;
  discovery: { gateway_id: string; enrollment: string; directories: number } | null;
}
/** How this gateway is linked to others. Read-only. */
export const gatewayFederation = (dir: string) => call<Federation>("gateway_federation", { dir });
/** One join token of this hub: never the token itself. */
export interface FedToken { token_id: string; label: string; created_at: number; created_by: string; member_id: string; revoked: boolean }
/** One cluster of member gateways; `open` is where new members land when the hub is open. */
export interface FedCluster { name: string; label: string; members: string[]; open: boolean }
export interface HubLists { tokens: FedToken[]; clusters: FedCluster[] }
/** The hub's join tokens and clusters. Read-only. */
export const federationLists = (dir: string) => call<HubLists>("federation_lists", { dir });
/** The federation changes the app can make; each is checked again in Rust. */
export type FedAction = "approve" | "revoke" | "move" | "create_cluster" | "delete_cluster" | "revoke_token" | "leave";
/** One federation change: approve/revoke/move a member, make or delete a cluster, revoke a token, or leave the hub. */
export const federationChange = (dir: string, action: FedAction, id = "", value = "") =>
  call<null>("federation_change", { dir, action, id, value });
/** Makes a join token and writes it to a new owner-only file; only its id and label come back. */
export const createFederationToken = (dir: string, label: string, path: string) =>
  call<FedToken>("create_federation_token", { dir, label, path });

export interface Setting {
  key: string; group: string; kind: string; default: string; min: number | null; max: number | null; options: string[]; help: string;
}
export interface Settings { settings: Setting[]; presets: { id: string; name: string; help: string; values: [string, string][] }[] }
/** Every gateway setting with help text, and the presets. Never current values. */
export const gatewaySettings = (dir: string) => call<Settings>("gateway_settings", { dir });
export interface Check { valid: boolean; key: string; error: string; note: string }
/** Runs the gateway's own rules on proposed settings; saves nothing. Secrets are refused in Rust. */
export const checkSettings = (dir: string, pairs: [string, string][]) => call<Check>("check_settings", { dir, pairs });

/** This setup's saved gateway settings, and the names compose.yml sets itself (those cannot be saved). */
export interface SavedSettings { values: [string, string][]; managed: string[] }
export const gatewaySavedSettings = (dir: string) => call<SavedSettings>("gateway_saved_settings", { dir });
export interface SaveResult { saved: boolean; check: Check; values: [string, string][] }
/**
 * Saves checked settings to this setup's gateway-settings.env (an empty value removes one); they apply on the next Start.
 * Security: the gateway checks the merged set first, and Rust refuses secret, Compose-managed and unsafe values.
 */
export const saveGatewaySettings = (dir: string, pairs: [string, string][]) =>
  call<SaveResult>("save_gateway_settings", { dir, pairs });

/**
 * Runs setup; `onLine` gets each output line while it runs (already masked and bounded in Rust).
 * Security: the lines are shown as React text only (CWE-79); the view keeps a bounded number (CWE-400).
 */
export function runSetup(dir: string, request: RequestDto, onLine: (line: string) => void): Promise<Outcome<RunResult>> {
  return call<RunResult>("run_setup", { dir, request }, onLine);
}
/** One line of "Sign-ins and keys": a plain value, or a secret named by `secret` (never its value). */
export interface InfoItem { label: string; value: string; note: string; secret: string; present: boolean; showable: boolean }
export interface SetupInfo { items: InfoItem[]; secrets_dir: string; set_up: boolean }
/** What setup made for this folder: addresses, e-mail, names and which secrets exist. No secret values. */
export const setupDetails = (dir: string) => call<SetupInfo>("setup_details", { dir });
/** One showable secret of this setup, only when the person pressed Show or Copy. `name` is a fixed id. */
export const revealSecret = (dir: string, name: string) => call<string>("reveal_secret", { dir, name });
/** One connection an isolation probe tried (core security.rs). */
export interface ProbeCheck { check: string; target: string; expect: string; ok: boolean; detail: string }
/** One isolation probe's run: verdict is "isolated" only with its summary line, exit 0 and no failed check. */
export interface ProbeResult {
  probe: string; network: string; verdict: "isolated" | "not_isolated" | "error"; checks: ProbeCheck[]; failed: number; error: string;
}
/** Runs this setup's isolation probes again, one short-lived container per internal network. Read-only. */
export const isolationCheck = (dir: string) => call<ProbeResult[]>("isolation_check", { dir });
/** One request a web tool sent out through the egress proxy. Never a body or a header. */
export interface EgressRow { time: string; kind: string; host: string; outcome: string; refused: boolean; bytes_up: number; bytes_down: number; ms: number }
/** The egress proxy's request lines, newest first; `enabled` is false when this setup has no web tools. */
export interface EgressLog { enabled: boolean; rows: EgressRow[]; error: string }
export const egressLog = (dir: string) => call<EgressLog>("egress_log", { dir });
/** How this computer's node reaches its gateway, from .env (core network.rs); every value already shape-checked. */
export interface NodeLink {
  has_node: boolean; gateway_id: string; address: string; path: "local" | "remote" | ""; tls: "pin" | "ca" | "system" | "none" | "";
  pin_short: string; node_name: string; node_scale: number; notes: string[];
}
export interface NodeLinkView { link: NodeLink; node: NodeStatus | null; node_error: string }
/** The node's gateway link and whether the node is joined now. Read-only. */
export const nodeLink = (dir: string) => call<NodeLinkView>("node_link", { dir });
/** One project copy on this computer's node that has a file history (NODE-SPEC 9.2). */
export interface CopyRow { workspace: string; last_time: number; bytes: number }
/** One change in a copy; kind and source are allow-listed in Rust. Never contents. */
export interface ChangeRow {
  time: number; kind: "created" | "changed" | "deleted" | "moved" | "mkdir" | "restored" | "synced" | "other";
  path: string; from: string; dir: boolean; bytes_before: number; bytes_after: number; added: number; removed: number;
  lines: boolean; files: number; version: number; source: "tool" | "sync" | "other"; tool: string;
}
export interface FileHistory { copies: CopyRow[]; workspace: string; changes: ChangeRow[]; error: string }
/** The node's copies with a history (no workspace), or one copy's changes, newest first. Read-only. */
export const fileHistory = (dir: string, workspace = "") => call<FileHistory>("file_history", { dir, workspace: workspace || null });

// ---- Account page: "Sign in with a P2P-AI account" (src-tauri/src/account_cmds.rs, ADR-030 A3) ----
// SECURITY: no command returns a token; the refresh token stays in Rust and the OS keychain (CWE-522).

/** The account as the home describes it (/v1/me). Shown as text only. */
export interface AccountProfile { id: string; email: string; name: string; totp: boolean; must_change: boolean; passkeys: number }
export interface AccountView {
  signed_in: boolean; home: string; host: string; profile: AccountProfile | null; must_change: boolean;
  /** From this setup's P2P_ACCOUNTS_HOMES, to prefill the box ("" when none). */
  suggested_home: string;
  /** A problem reaching the home while the sign-in is kept, or why it ended ("" when none). */
  warning: string;
}
export interface AccountSession { id: string; client: string; device: string; created: number; last_used: number; current: boolean }
export interface GatewayCheck { gateway_id: string; accepted: boolean; status: number; message: string }

export const accountStatus = (dir: string) => call<AccountView>("account_status", { dir });
/** Opens the local port and the system browser; returns the sign-in page's address to show as a fallback link. */
export const accountBegin = (home: string) => call<{ url: string; opened: boolean }>("account_begin", { home });
/** Waits (up to 5 minutes) for the browser to come back. */
export const accountWait = (dir: string) => call<AccountView>("account_wait", { dir });
export const accountCancel = () => call<null>("account_cancel", {});
export const accountSignOut = () => call<null>("account_sign_out", {});
export const accountSessions = () => call<AccountSession[]>("account_sessions", {});
export const accountEndSession = (id: string) => call<null>("account_end_session", { id });
export const accountChangePassword = (current: string, next: string) => call<null>("account_change_password", { current, new: next });
/** The value for Setup's "Account sign-in (universal P2P-AI accounts)" option. */
export const accountGatewayValue = () => call<string>("account_gateway_value", {});
export const accountCheckGateway = (dir: string) => call<GatewayCheck>("account_check_gateway", { dir });

// NR-18 "Sign this gateway in": the operator sign-in goes from Rust straight to this computer's gateway; no token here.
export interface OperatorSetup { issuer: string; audience: string }
export interface OperatorStatus {
  /** GATEWAY_DISCOVERY_OPERATOR=on in this setup's .env. */
  configured: boolean; setup: OperatorSetup | null;
  /** The gateway's last publish problem (fixed text, never a token); "" after a success. */
  last_error: string;
  /** False when the gateway did not answer (not started). */
  reachable: boolean;
}
export const accountOperatorStatus = (dir: string) => call<OperatorStatus>("account_operator_status", { dir });
export const accountOperatorBegin = (dir: string) => call<{ url: string; opened: boolean }>("account_operator_begin", { dir });
export const accountOperatorWait = (dir: string) => call<OperatorStatus>("account_operator_wait", { dir });
export const accountOperatorSignOut = (dir: string) => call<OperatorStatus>("account_operator_sign_out", { dir });

/** Contributor screen (core/src/contributor.rs): the built-in node this setup runs. */
export interface ContributorTarget { gateway_id: string; program_ready: boolean }
export interface ContributorNode { peer_id: string; node: string; approved: boolean | null; quarantined: boolean; this_node: boolean }
/** One contributor action's result. Never a token. */
export interface ContributorOutcome {
  ok: boolean; action: string; peer_id: string; gateway_id: string; message: string; status: number;
  nodes: ContributorNode[]; max_nodes: number; combined: number | null; quarantined_nodes: number;
}
export type ContributorAction = "bind" | "status" | "unbind";
export const accountContributorInfo = (dir: string) => call<ContributorTarget | null>("account_contributor_info", { dir });
export const accountContributorBegin = (dir: string, home: string, action: ContributorAction) =>
  call<{ url: string; opened: boolean }>("account_contributor_begin", { dir, home, action });
export const accountContributorWait = (dir: string) => call<ContributorOutcome>("account_contributor_wait", { dir });

/** The split model of this setup (setup.sh --split-model) and whether this app runs its helper now. */
export interface SplitStatus {
  running: boolean; configured: boolean; helper_found: boolean;
  model_name: string; arch: string; layers: number; split: number; backend: string;
  head_gpu: number; tail_gpu: number; model_bytes: number;
  /** ADR-038 E5: engine chosen at init ("auto" | "cpp" | "nexus") and the one used at the last start ("" before). */
  engine: string; last_engine: string; last_engine_reason: string;
  helper_log: string[]; tail_log: string[]; head_log: string[];
}
/** Reads the split model's state and logs (read-only). */
export const splitStatus = (dir: string) => call<SplitStatus>("split_status", { dir });
/** Starts the split helper: the two stages on this computer's GPUs, until Stop or the app closes. */
export const splitStart = (dir: string) => call<null>("split_start", { dir });
/** Stops the split helper and both stages. */
export const splitStop = () => call<null>("split_stop", {});

/** The Codex helper's `--check` answer (winjobs.rs CodexCheck): backends allow-listed, tag cleaned. */
export interface CodexCheck { codex: string; setup_complete: boolean; backends: string[] }
/** Windows jobs on this computer (setup.sh --windows-jobs codex-elevated, ADR-037 P2). */
export interface WinJobsStatus {
  running: boolean; wanted: boolean; windows: boolean; programs_found: boolean; port: number;
  check: CodexCheck | null; log: string[];
}
/** Reads the Windows jobs settings, programs and runner log; with `check`, also asks the Codex helper (read-only). */
export const winjobsStatus = (dir: string, check: boolean) => call<WinJobsStatus>("winjobs_status", { dir, check });
/** "setup" (one-time, Windows asks for administrator approval) or "uninstall" (the same prompt; removes it). */
export const winjobsAction = (dir: string, action: "setup" | "uninstall") => call<string>("winjobs_action", { dir, action });
/** Starts the Windows jobs runner (127.0.0.1 only) until Stop or the app closes. */
export const winjobsStart = (dir: string) => call<null>("winjobs_start", { dir });
/** Stops the Windows jobs runner. */
export const winjobsStop = () => call<null>("winjobs_stop", {});

/** The built-in sandbox engine (ADR-057 NB4, builtin.rs Info): Go node + native sandbox runner as programs. */
export interface BuiltinStatus {
  running: boolean;
  /** "linux-native", "windows-mxc", or null where the system has no built-in backend yet (macOS). */
  backend: string | null;
  programs_found: boolean;
  prepared: boolean;
  /** Toolchain packs (Node.js; Python on Windows) are installed for jobs (ADR-057 NB5). */
  packs: boolean;
}
/** The node settings sent with a join file; Rust reads the file and checks every value (builtin.rs). */
export interface BuiltinJoin {
  path: string; name: string; models: string[]; role: "both" | "tools"; ollama_url: string; runner_port?: number;
  /** Web tools on this node (ADR-057 NB7): "brokered" (Linux default: sandboxed runner, host-side proxy), "off",
   *  or "unsandboxed" (INSECURE opt-in; the gateway must also allow it). Rust checks the value. */
  web?: "brokered" | "off" | "unsandboxed";
}
/** Reads the built-in engine's state for this setup (read-only). */
export const builtinStatus = (dir: string) => call<BuiltinStatus>("builtin_status", { dir });
/** Joins a gateway with the built-in engine: Rust reads the join file and writes node.json (owner-only). */
export const builtinJoin = (dir: string, request: BuiltinJoin) => call<null>("builtin_join", { dir, request });
/** Starts the runner (it proves its sandbox first) and then the node, until Stop or the app closes. */
export const builtinStart = (dir: string) => call<null>("builtin_start", { dir });
/** Downloads the pinned toolchain packs (SHA-256 checked by p2psandbox); returns one line per pack. */
export const builtinInstallPacks = (dir: string) => call<string[]>("builtin_install_packs", { dir });
/** Stops the built-in node and runner. */
export const builtinStop = () => call<null>("builtin_stop", {});

/** The limits a person lends this computer within (hosting.rs, plan row DSV-70). Bytes; 0 means no limit for the uploads. */
export interface HostingLimits {
  folders: { path: string; max_bytes: number }[];
  keep_free_bytes: number; upload_per_day_bytes: number; upload_bytes_per_second: number;
  hours: string[]; owners: { key: string; max_bytes: number }[]; relays: string[];
  hole_punching: boolean; show_sites: boolean;
}
export interface HostingStatus {
  program_found: boolean;
  /** The provider's key and addresses while this computer lends. */
  lending: { provider_key: string; listen: string; web?: string } | null;
  messages: string;
  /** Lending ended by itself since the last look. */
  ended: boolean;
  limits: HostingLimits;
  /** False before the first save: the limits are suggestions then. */
  saved: boolean;
  usage: { provider_key: string; folders: { path: string; max_bytes: number; used_bytes: number; free_bytes: number }[]; sent_today_bytes: number; open_now: boolean } | null;
  problem: string;
  /** The folder with the owner's secret, to back up. */
  home: string | null;
  owner_ready: boolean;
  /** Name and address of the site that is previewed now. */
  preview: [string, string] | null;
}
/** One kind of lending in the limits file. */
export type LendKind = "storage" | "sites" | "compute" | "sandbox" | "web";
/** The limits file of the whole computer (lending.rs, docs/configuration/lend-limits.md). 0 and an empty list mean no limit. */
export interface Lend {
  format: string; paused: boolean; off: string[]; hours: string[];
  keep_free_bytes: number; storage_max_bytes: number; upload_per_day_bytes: number; upload_bytes_per_second: number;
  max_jobs: number; max_cpu_percent: number; max_ram_percent: number; max_gpu_percent: number; own_gateways: string[];
}
export interface LendingStatus {
  limits: Lend;
  /** False when there is no limits file yet. */
  saved: boolean;
  /** Why each kind is refused now ("" = it is lent), and what all programs sent today; null without the program. */
  now: { refused: Record<string, string>; sent_today_bytes: number } | null;
  problem: string;
}
export const lendingStatus = (dir: string) => call<LendingStatus>("lending_status", { dir });
/** Saves the limits after p2phost accepted them. Every lending program follows within 2 seconds. */
export const lendingSave = (dir: string, limits: Lend) => call<null>("lending_save", { dir, limits });

/** How a run of p2phost ended; `data` is its JSON answer, also for a failed push. */
export interface HostingDone { ok: boolean; data: unknown; message: string }
/** The closed list of actions in hosting.rs; Rust refuses everything else. */
export type HostingAction =
  | { do: "init" | "sites" | "providers" | "remove_relays" | "push" | "check" }
  | { do: "add_provider"; peer: string } | { do: "remove_provider"; key: string } | { do: "add_relay"; url: string }
  | { do: "publish"; site: string; dir: string; one_page: boolean; days: number; reviewed: string[] }
  | { do: "releases"; site: string } | { do: "rollback"; site: string; to: number };
export const hostingStatus = (dir: string) => call<HostingStatus>("hosting_status", { dir });
/** Saves the limits after p2phost accepted them; a running lender starts again with them. */
export const hostingSave = (dir: string, limits: HostingLimits) => call<null>("hosting_save", { dir, limits });
export const hostingStart = (dir: string) => call<null>("hosting_start", { dir });
export const hostingStop = () => call<null>("hosting_stop", {});
export const hostingAction = (dir: string, action: HostingAction) => call<HostingDone>("hosting_action", { dir, action });
/** Opens the newest release of a site in the browser, from this computer only. Returns the address. */
export const hostingPreview = (dir: string, site: string) => call<string>("hosting_preview", { dir, site });

/** Shared pages, tables and canvases (pages.rs, plan rows DSV-30 to DSV-32): a block, and a page as `p2phost page show` prints it. */
export interface PageBlockText { kind: string; text: string; indent?: number; done?: boolean }
export interface PageBlock extends PageBlockText {
  id: string;
  /** Names what this view shows of the block, for the next change of it. */
  rev: string;
  /** What other people wrote in this block at the same time. */
  others?: PageBlockText[];
}
/** A part of a table (col, row, view, form) or of a canvas (shape, comment). All fields are texts. */
export interface Part { id: string; is: string; fields: Record<string, string> }
export type DocKind = "page" | "table" | "canvas";
export interface SharedPage {
  id: string; kind: DocKind; title: string; role: "owner" | "editor" | "reader" | ""; me: string;
  members: { id: string; name: string; role: string }[];
  providers: number;
  /** Unix seconds of the last sync with a provider; 0 = never. */
  synced: number;
  /** This computer has changes that no provider has yet. */
  waiting: boolean;
  removed?: boolean;
  /** Of a page. */
  blocks?: PageBlock[];
  /** Of a table or a canvas, in order; on a canvas later parts lie on top. */
  parts?: Part[];
  /** Of a table: view -> the rows it shows, filtered and sorted by the program. */
  shown?: Record<string, string[]>;
  /** Of a table, for its owner: the forms that take answers -> how many came so far. */
  forms?: Record<string, number>;
}
export type PageEdit =
  | { do: "title"; title: string } | { do: "add"; after: string; block: PageBlockText } | { do: "set"; id: string; rev: string; block: PageBlockText }
  | { do: "add"; after: string; is: string; fields: Record<string, string> } | { do: "set"; id: string; fields: Record<string, string> }
  | { do: "move"; id: string; after: string } | { do: "remove"; id: string; rev?: string };
/** What the person behind a form code is asked (shareddoc/form.go). */
export interface FormColumn { id: string; name: string; type: string; options?: string[]; need?: boolean }
export interface PageForm { title: string; note?: string; columns: FormColumn[] }
/** The closed list of actions in pages.rs; Rust refuses everything else. */
export type PageAction =
  | { do: "list" } | { do: "new"; kind: DocKind; title: string; name: string; text: string } | { do: "show" | "sync" | "export"; page: string }
  | { do: "edit"; page: string; edits: PageEdit[] } | { do: "invite"; page: string; name: string; editor: boolean } | { do: "join"; code: string }
  | { do: "remove_member"; page: string; member: string } | { do: "publish"; page: string; site: string; part: string }
  | { do: "save"; page: string; folder: string; title: string; format: "md" | "html" | "csv" | "svg"; part: string }
  | { do: "form"; page: string; form: string } | { do: "fill"; code: string; cells?: Record<string, string> } | { do: "leave"; page: string; force: boolean };
export const pagesAction = (dir: string, action: PageAction) => call<HostingDone>("pages_action", { dir, action });
export const hostingPreviewStop = () => call<null>("hosting_preview_stop", {});

/** The benchmark provider of the Network page (bench_cmds.rs and the core's bench_kit.rs). */
export interface BenchSettings { gateway_url: string; floor_gb: number; work_dir: string }
export interface BenchStatus {
  /** null when this app has no benchmark programs, or none that can be used (`kit_error` says why). */
  kit: { questions: Record<string, number>; test_build: boolean } | null;
  kit_error: string;
  settings: BenchSettings;
  key_saved: boolean;
  /** This setup's own gateway, or "". */
  local_gateway: string;
  state: "stopped" | "running" | "busy";
  /** Public key that the provider of the last start signs with, or "". */
  signer: string;
  log: string[];
}
export const benchStatus = (dir: string) => call<BenchStatus>("bench_status", { dir });
/** Saves the settings; `key` null keeps the saved key. The key goes to Rust only and never comes back. */
export const benchSave = (dir: string, settings: BenchSettings, key: string | null) => call<null>("bench_save", { dir, settings, key });
export const benchForgetKey = (dir: string) => call<null>("bench_forget_key", { dir });
/** Makes a key on this setup's own gateway and saves it with that gateway's address. */
export const benchMakeKey = (dir: string) => call<null>("bench_make_key", { dir });
export const benchStart = (dir: string) => call<null>("bench_start", { dir });
/** Returns when the provider has cleaned up, which can take some seconds. */
export const benchStop = () => call<null>("bench_stop", {});

// ---- Wave N4/N7 WaitDAG & governance gateway routes (NXH-W7-02, P2P-AI-Gateways/Go/internal/gateway/wave4_api.go)
// All calls go through Rust Tauri IPC so the webview CSP (connect-src ipc:) holds and no API/admin key ever reaches
// the webview (CWE-522). Until the matching Rust commands are registered in src-tauri/src/main.rs, call<T> returns
// an Outcome error which waitDagGateway.mapIpcOutcomeError surfaces cleanly as "unavailable" (preview mode).

/** Imports a validated nexus.wait_state.v1 snapshot via POST /v1/agent/waits/dag/import. */
export const waitDagImport = (dir: string, snapshot: WaitDagSnapshotWire) =>
  call<GatewayHttpReply>("wait_dag_import", { dir, snapshot });
/** Exports a tenant-owned nexus.wait_state.v1 snapshot via GET /v1/agent/waits/dag/export?session_id=. */
export const waitDagExport = (dir: string, sessionId: string) =>
  call<GatewayHttpReply>("wait_dag_export", { dir, sessionId });
/** Exports a validated checkpoint file via the OS save picker (zero path strings cross IPC; CCR-3, CWE-22). */
export const waitDagExportCheckpointFile = (dir: string, sessionId: string) =>
  call<WaitDagCheckpointFileReply>("wait_dag_export_checkpoint_file", { dir, sessionId });
/** Restores a validated checkpoint file via the OS open picker (zero path strings cross IPC; CCR-3, CWE-22). */
export const waitDagRestoreCheckpointFile = (dir: string) =>
  call<WaitDagCheckpointFileReply>("wait_dag_restore_checkpoint_file", { dir });
/** Evaluates OpenLife autonomous guardrails via POST /v1/governance/openlife-eval. */
export const openLifeEval = (dir: string, request: OpenLifeEvalRequestWire) =>
  call<GatewayHttpReply>("openlife_eval", { dir, request });
/** Records one canary health probe via POST /v1/governance/canary-probe. */
export const canaryProbe = (dir: string, request: CanaryProbeRequestWire) =>
  call<GatewayHttpReply>("canary_probe", { dir, request });
/** Evaluates residency pinning and HHI concentration via POST /v1/governance/residency-hhi. */
export const residencyHhi = (dir: string, request: ResidencyHhiRequestWire) =>
  call<GatewayHttpReply>("residency_hhi", { dir, request });
/** Manually fetches GET /v1/p2p/ledger/dual (13 chains / 12 exchanges, counts, admin-only receipts; CCR-5). */
export const dualLedger = (dir: string) =>
  call<GatewayHttpReply>("dual_ledger", { dir });
