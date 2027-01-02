/**
 * waitDagGateway.ts -- Pure request builders, strict validators, response parsers,
 * error mappers, and canonical nexus.wait_state.v1 fixtures for the Wave N4/N7
 * WaitDAG & governance gateway routes (NXH-W7-02):
 *   - POST /v1/agent/waits/dag/import
 *   - GET  /v1/agent/waits/dag/export?session_id=
 *   - POST /v1/governance/openlife-eval
 *   - POST /v1/governance/canary-probe
 *   - POST /v1/governance/residency-hhi
 *   - GET  /v1/p2p/ledger/dual
 *
 * Parity: matches Go P2P-AI-Gateways/Go/internal/gateway/{wave4_api,dual_ledger}.go,
 * internal/waitboard/{waitdag,dag,mcp_dag}.go, and internal/wave4gov/governance.go.
 *
 * Trust boundary & security:
 *   - The desktop app webview CSP forbids direct HTTP fetch() to gateway URLs
 *     (connect-src ipc: http://ipc.localhost) and never holds API/admin keys (CWE-522).
 *     Callers invoke these builders/parsers around the existing src/ipc.ts Outcome<T>
 *     Tauri IPC wrapper only.
 *   - CWE-20 / CWE-22: strict ASCII ID allow-list (1..=128 [a-zA-Z0-9._-], rejects
 *     ".." segments), exact JSON key allow-lists (DisallowUnknownFields parity),
 *     reference integrity, and 3-color cycle detection.
 *   - CWE-203 / CWE-639: HTTP 404 always maps to the uniform message
 *     "Session not found" without echoing server text or distinguishing missing
 *     vs cross-tenant sessions.
 *   - CWE-400: 64 KiB envelope ceiling, 1..=900 s timers, <= 32 active timers,
 *     <= 128 stored timers/subtasks, <= 16 deps/blockers, <= 8 wake_on IDs,
 *     and Retry-After clamped to 1..=60 s.
 *   - CWE-117: ASCII control characters are stripped from error text.
 *   - CCR-5: zero polling timers or background loops.
 *
 * Dependencies: pure ./dualLedger.ts (zero DOM/network deps) and type-only import
 *   from ./components/WaitDagPhysicsModel.ts.
 */
import type {
  SubtaskKind,
  WaitDagSubtask,
  WaitDagTimer,
} from "./components/WaitDagPhysicsModel.ts";
import {
  DUAL_LEDGER_CHAINS,
  DUAL_LEDGER_EXCHANGES,
  validateReceiptShape,
  type DualReceipt,
} from "./dualLedger.ts";

export const WAIT_STATE_SCHEMA_V1 = "nexus.wait_state.v1" as const;

export const WAIT_DAG_IMPORT_PATH = "/v1/agent/waits/dag/import" as const;
export const WAIT_DAG_EXPORT_PATH = "/v1/agent/waits/dag/export" as const;
export const OPENLIFE_EVAL_PATH = "/v1/governance/openlife-eval" as const;
export const CANARY_PROBE_PATH = "/v1/governance/canary-probe" as const;
export const RESIDENCY_HHI_PATH = "/v1/governance/residency-hhi" as const;
export const DUAL_LEDGER_PATH = "/v1/p2p/ledger/dual" as const;

export const MAX_DAG_ID_LEN = 128;
export const MAX_DAG_TIMER_SECS = 900;
export const MAX_DAG_ACTIVE_TIMERS = 32;
export const MAX_DAG_STORED_TIMERS = 128;
export const MAX_DAG_SUBTASKS = 128;
export const MAX_DAG_DEPS_PER_SUBTASK = 16;
export const MAX_DAG_WAKE_ON_IDS = 8;
export const MAX_DAG_ENVELOPE_BYTES = 64 * 1024;
export const MAX_RETRY_AFTER_SECS = 60;
export const MAX_ERROR_MESSAGE_LEN = 240;

export const MAX_OPENLIFE_DAILY_CAP_MICRO = 100_000_000;
export const MAX_QUARANTINED_TOKENS = 64;
export const MAX_CANARY_FAILED_PROBES = 2;
export const MAX_CANARY_DRIFT = 10.0;
export const MAX_PROVIDER_SHARES = 256;
export const MAX_DUAL_LEDGER_RECEIPTS = 2000;
export const MAX_DUAL_LEDGER_RESPONSE_BYTES = 2 * 1024 * 1024;
export const DUAL_LEDGER_RHO_SHED_THRESHOLD = 0.8;
export const DUAL_LEDGER_MIN_FREE_RAM_MIB = 1024;

/** Uniform user-visible message for HTTP 404 (never leaks session or tenant existence). */
export const UNIFORM_NOT_FOUND_MESSAGE = "Session not found" as const;
export const IPC_UNAVAILABLE_MESSAGE =
  "Live gateway IPC bridge is not connected in this build; showing local preview only." as const;

export type GatewayErrorKind =
  | "not_found"
  | "bad_request"
  | "unauthorized"
  | "too_large"
  | "rate_limited"
  | "unavailable"
  | "http_error"
  | "invalid_response";

export interface GatewayClientError {
  kind: GatewayErrorKind;
  status: number;
  code: string;
  message: string;
  retryAfterSecs?: number;
}

export type GatewayResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: GatewayClientError };

/** Optional structured HTTP reply envelope returned by a Rust Tauri IPC command. */
export interface GatewayHttpReply {
  status: number;
  body: unknown;
  retry_after_secs?: number;
  retry_after?: string;
}

/** Reply envelope returned by picker-first native checkpoint file IPC commands (no path crosses IPC). */
export interface WaitDagCheckpointFileReply {
  cancelled: boolean;
  reply?: GatewayHttpReply;
}

export type CheckpointFileResult<T> =
  | { ok: true; cancelled: true }
  | { ok: true; cancelled: false; value: T }
  | { ok: false; error: GatewayClientError };

/** Matches Go `waitboard.WaitTimerSpec` wire JSON. */
export interface WaitTimerWire {
  timer_id: string;
  duration_secs: number;
  remaining_secs: number;
  wake_on: string[];
  active: boolean;
}

/** Matches Go `waitboard.DAGSubtask` wire JSON. */
export interface DagSubtaskWire {
  subtask_id: string;
  kind: SubtaskKind;
  depends_on: string[];
  blocked_by_timers: string[];
  priority: number;
  interrupts_foreground: boolean;
  completed: boolean;
}

/** Matches Go `waitboard.WaitDAGSnapshot` wire JSON (`nexus.wait_state.v1`). */
export interface WaitDagSnapshotWire {
  schema: typeof WAIT_STATE_SCHEMA_V1;
  session_id: string;
  timers: WaitTimerWire[];
  subtasks: DagSubtaskWire[];
}

/** Matches Go `waitboard.WaitDAGScheduleResult` wire JSON. */
export interface WaitDagScheduleWire {
  selected_subtask_id: string | null;
  active_timer_count: number;
  skipped_interrupting: number;
  ready_subtask_ids: string[];
}

/** Matches `POST /v1/agent/waits/dag/import` 200 JSON body. */
export interface WaitDagImportResponseWire {
  ok: true;
  session_id: string;
  schema: typeof WAIT_STATE_SCHEMA_V1;
  snapshot: WaitDagSnapshotWire;
  schedule: WaitDagScheduleWire;
  interrupts_foreground: false;
}

/** Matches Go `wave4gov.OpenLifeSafetyRequest` wire JSON. */
export interface OpenLifeEvalRequestWire {
  default_enabled: boolean;
  wake_interval_secs: number;
  daily_spend_cap_micro_credits: number;
  spent_today_micro_credits: number;
  proposed_spend_micro_credits: number;
  captcha_encountered?: boolean;
  unsolicited_tokens?: string[];
  attempt_auto_claim_unsolicited?: boolean;
}

/** Matches Go `wave4gov.OpenLifeSafetyResult` wire JSON. */
export interface OpenLifeEvalResultWire {
  allowed: boolean;
  state: string;
  reason: string;
  requires_human: boolean;
  effective_wake_secs: number;
  remaining_daily_micro_credits: number;
  auto_claimed: boolean;
  quarantined_tokens: string[];
}

export interface OpenLifeEvalResponseWire {
  ok: true;
  evaluation: OpenLifeEvalResultWire;
}

/** Matches Go `wave4gov.CanaryProbeRequest` wire JSON. */
export interface CanaryProbeRequestWire {
  service_id: string;
  last_known_good: string;
  max_failed_probes?: number;
  max_drift?: number;
  probe: {
    candidate_version: string;
    status_code: number;
    drift_score: number;
    has_nan?: boolean;
  };
}

/** Matches Go `wave4gov.CanaryDecision` wire JSON. */
export interface CanaryDecisionWire {
  service_id: string;
  active_version: string;
  candidate_version: string;
  last_known_good: string;
  failed_probes: number;
  max_failed_probes: number;
  probe_seq: number;
  demoted: boolean;
  state: string;
  trigger_reason?: string;
  receipt_sha256: string;
}

export interface CanaryProbeResponseWire {
  ok: true;
  decision: CanaryDecisionWire;
}

export type ResidencyTierWire = "private" | "trusted" | "public";

/** Matches Go `wave4gov.ResidencyHHIRequest` wire JSON. */
export interface ResidencyHhiRequestWire {
  data_residency: ResidencyTierWire;
  target_residency: ResidencyTierWire;
  allow_public_fallback?: boolean;
  provider_shares?: number[];
}

/** Matches Go `wave4gov.ResidencyHHIResult` wire JSON. */
export interface ResidencyHhiResultWire {
  allowed: boolean;
  data_residency: ResidencyTierWire;
  target_residency: ResidencyTierWire;
  reason: string;
  hhi: number;
  hhi_threshold: number;
  hhi_alert: boolean;
  hhi_status: string;
  alerts: string[];
  policy_digest_sha256: string;
}

export interface ResidencyHhiResponseWire {
  ok: true;
  evaluation: ResidencyHhiResultWire;
}

/** Matches `GET /v1/p2p/ledger/dual` wire JSON plus optional physics telemetry fields. */
export interface DualLedgerSyncResult {
  supportedChains: string[];
  supportedExchanges: string[];
  chainParityOk: boolean;
  exchangeParityOk: boolean;
  chainCount: bigint;
  exchangeCount: bigint;
  receiptCount: number;
  receiptsAdminVisible: boolean;
  receipts: DualReceipt[];
  totalCreditsDelta: bigint;
  totalCryptoMicroUsd: bigint;
  freeByDefault: true;
  defaultWallets: 0;
  utilizationRho: number | null;
  rhoLoadShed: boolean;
  freeOsRamMiB: number | null;
  flm05LowRam: boolean;
}

export interface BuiltGetRequest {
  ok: true;
  method: "GET";
  path: string;
}

export interface BuiltJsonRequest {
  ok: true;
  method: "POST";
  path: string;
  headers: { "Content-Type": "application/json" };
  body: string;
  byteLength: number;
}

export interface BuiltExportRequest {
  ok: true;
  method: "GET";
  path: string;
  sessionId: string;
}

export interface WaitDagSessionPreset {
  id: string;
  label: string;
}

export interface WaitDagFixturePreset {
  id: string;
  label: string;
  description: string;
  snapshot: WaitDagSnapshotWire;
}

/** Picker-first session presets (CCR-3: no free-form textbox required). */
export const WAIT_DAG_SESSION_PRESETS: readonly WaitDagSessionPreset[] = [
  { id: "session-ci-fanout", label: "session-ci-fanout (CI + MCP waits)" },
  { id: "session-p2p-merge", label: "session-p2p-merge (quorum map-merge)" },
  { id: "session-wave7-demo", label: "session-wave7-demo (settled demo)" },
  { id: "session-missing-check", label: "session-missing-check (404 probe)" },
] as const;

/** Canonical preset `nexus.wait_state.v1` DAG fixtures (CCR-3: no free-form JSON textbox). */
export const WAIT_DAG_FIXTURE_PRESETS: readonly WaitDagFixturePreset[] = [
  {
    id: "ci-parallel-wait",
    label: "CI parallel wait (2 active timers, 3 subtasks)",
    description: "Matches preview WaitDAG with one foreground-interrupting task skipped (CCR-1).",
    snapshot: {
      schema: WAIT_STATE_SCHEMA_V1,
      session_id: "session-ci-fanout",
      timers: [
        {
          timer_id: "t-ci-build",
          duration_secs: 300,
          remaining_secs: 180,
          wake_on: ["ci_build_done"],
          active: true,
        },
        {
          timer_id: "t-mcp-scrape",
          duration_secs: 900,
          remaining_secs: 840,
          wake_on: ["scrape_ready", "user_abort"],
          active: true,
        },
      ],
      subtasks: [
        {
          subtask_id: "sub-blocked-merge",
          kind: "p2p_map_merge",
          depends_on: [],
          blocked_by_timers: ["t-ci-build"],
          priority: 100,
          interrupts_foreground: false,
          completed: false,
        },
        {
          subtask_id: "sub-fg-noisy",
          kind: "dag_route",
          depends_on: [],
          blocked_by_timers: [],
          priority: 99,
          interrupts_foreground: true,
          completed: false,
        },
        {
          subtask_id: "sub-ready-docs",
          kind: "dag_route",
          depends_on: [],
          blocked_by_timers: [],
          priority: 50,
          interrupts_foreground: false,
          completed: false,
        },
      ],
    },
  },
  {
    id: "p2p-map-merge",
    label: "P2P map-merge (1 active timer, 2 chained subtasks)",
    description: "Chained dag_route -> p2p_map_merge gated by a 60 s quorum timer.",
    snapshot: {
      schema: WAIT_STATE_SCHEMA_V1,
      session_id: "session-p2p-merge",
      timers: [
        {
          timer_id: "t-quorum-wait",
          duration_secs: 60,
          remaining_secs: 45,
          wake_on: ["peer_quorum_ready"],
          active: true,
        },
      ],
      subtasks: [
        {
          subtask_id: "sub-map-shard",
          kind: "dag_route",
          depends_on: [],
          blocked_by_timers: [],
          priority: 80,
          interrupts_foreground: false,
          completed: false,
        },
        {
          subtask_id: "sub-reduce-merge",
          kind: "p2p_map_merge",
          depends_on: ["sub-map-shard"],
          blocked_by_timers: ["t-quorum-wait"],
          priority: 90,
          interrupts_foreground: false,
          completed: false,
        },
      ],
    },
  },
  {
    id: "settled-ready",
    label: "Settled timer (1 resolved timer, 1 ready subtask)",
    description: "Resolved 15 s warmup timer releasing a single non-interrupting dispatch.",
    snapshot: {
      schema: WAIT_STATE_SCHEMA_V1,
      session_id: "session-wave7-demo",
      timers: [
        {
          timer_id: "t-warmup",
          duration_secs: 15,
          remaining_secs: 0,
          wake_on: [],
          active: false,
        },
      ],
      subtasks: [
        {
          subtask_id: "sub-dispatch-eval",
          kind: "dag_route",
          depends_on: [],
          blocked_by_timers: ["t-warmup"],
          priority: 60,
          interrupts_foreground: false,
          completed: false,
        },
      ],
    },
  },
] as const;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const UTF8_ENCODER = new TextEncoder();

const SNAPSHOT_KEYS = new Set(["schema", "session_id", "timers", "subtasks"]);
const TIMER_KEYS = new Set(["timer_id", "duration_secs", "remaining_secs", "wake_on", "active"]);
const SUBTASK_KEYS = new Set([
  "subtask_id",
  "kind",
  "depends_on",
  "blocked_by_timers",
  "priority",
  "interrupts_foreground",
  "completed",
]);

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hasOnlyKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): string | null {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) return key;
  }
  return null;
}

function sanitizeText(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") return fallback;
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, MAX_ERROR_MESSAGE_LEN);
  return cleaned.length > 0 ? cleaned : fallback;
}

function isNonNegativeSafeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && Number.isSafeInteger(v) && v >= 0;
}

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((item) => typeof item === "string");
}

function parseRetryAfter(raw: unknown): number | undefined {
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    return Math.min(MAX_RETRY_AFTER_SECS, Math.max(1, Math.ceil(raw)));
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (/^\d+$/.test(trimmed)) {
      const parsed = Number(trimmed);
      if (Number.isFinite(parsed) && parsed > 0) {
        return Math.min(MAX_RETRY_AFTER_SECS, Math.max(1, Math.ceil(parsed)));
      }
    }
  }
  return undefined;
}

function badRequest(message: string, code = "bad_request"): GatewayClientError {
  return { kind: "bad_request", status: 400, code, message: sanitizeText(message, "Invalid request") };
}

function invalidResponse(message: string): GatewayClientError {
  return {
    kind: "invalid_response",
    status: 502,
    code: "invalid_response",
    message: sanitizeText(message, "Invalid gateway response"),
  };
}

/**
 * Matches Go `validDAGID` and Rust `is_valid_wait_id`: 1..=128 ASCII [a-zA-Z0-9._-],
 * plus rejects ".." segments as CWE-22 defense-in-depth.
 */
export function isValidDagId(id: string): boolean {
  if (typeof id !== "string" || id.length === 0 || id.length > MAX_DAG_ID_LEN) return false;
  if (id === "." || id.includes("..")) return false;
  for (let i = 0; i < id.length; i += 1) {
    const c = id.charCodeAt(i);
    const alpha = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    const digit = c >= 48 && c <= 57;
    if (!alpha && !digit && c !== 45 && c !== 95 && c !== 46) return false;
  }
  return true;
}

/** Validates a WaitDAG `session_id` before sending any request. */
export function validateSessionId(
  sessionId: string,
): { ok: true; sessionId: string } | { ok: false; error: GatewayClientError } {
  if (!isValidDagId(sessionId)) {
    return {
      ok: false,
      error: badRequest(
        "Invalid session_id: expected 1..128 ASCII [a-zA-Z0-9._-] without '..' segments.",
        "invalid_session_id",
      ),
    };
  }
  return { ok: true, sessionId };
}

function validateUniqueIdList(
  list: unknown,
  maxLen: number,
  label: string,
): { ok: true; ids: string[] } | { ok: false; message: string } {
  if (!isStringArray(list)) return { ok: false, message: `${label} must be an array of strings` };
  if (list.length > maxLen) return { ok: false, message: `${label} exceeds max ${maxLen}` };
  const seen = new Set<string>();
  const out: string[] = [];
  for (const id of list) {
    if (!isValidDagId(id)) return { ok: false, message: `${label} contains invalid id` };
    if (seen.has(id)) return { ok: false, message: `${label} contains duplicate id` };
    seen.add(id);
    out.push(id);
  }
  out.sort();
  return { ok: true, ids: out };
}

/**
 * Strictly validates a `nexus.wait_state.v1` WaitDAGSnapshot payload with
 * unknown-field rejection, bounds checks, reference integrity, and cycle checks.
 */
export function validateWaitDagSnapshot(
  raw: unknown,
): { ok: true; snapshot: WaitDagSnapshotWire } | { ok: false; error: GatewayClientError } {
  if (!isPlainObject(raw)) {
    return { ok: false, error: badRequest("WaitDAG snapshot must be a JSON object") };
  }
  const extraSnapKey = hasOnlyKeys(raw, SNAPSHOT_KEYS);
  if (extraSnapKey !== null) {
    return { ok: false, error: badRequest(`Unknown snapshot field: ${extraSnapKey}`) };
  }
  if (raw.schema !== WAIT_STATE_SCHEMA_V1) {
    return { ok: false, error: badRequest(`schema must be ${WAIT_STATE_SCHEMA_V1}`) };
  }
  if (typeof raw.session_id !== "string" || !isValidDagId(raw.session_id)) {
    return { ok: false, error: badRequest("Invalid snapshot session_id", "invalid_session_id") };
  }
  if (!Array.isArray(raw.timers)) {
    return { ok: false, error: badRequest("timers must be an array") };
  }
  if (raw.timers.length > MAX_DAG_STORED_TIMERS) {
    return { ok: false, error: badRequest(`timers exceeds ${MAX_DAG_STORED_TIMERS} cap`, "wait_dag_limit_exceeded") };
  }
  if (!Array.isArray(raw.subtasks)) {
    return { ok: false, error: badRequest("subtasks must be an array") };
  }
  if (raw.subtasks.length > MAX_DAG_SUBTASKS) {
    return { ok: false, error: badRequest(`subtasks exceeds ${MAX_DAG_SUBTASKS} cap`, "subtask_limit_exceeded_128") };
  }

  const timerIds = new Set<string>();
  const timers: WaitTimerWire[] = [];
  let activeCount = 0;

  for (const item of raw.timers) {
    if (!isPlainObject(item)) return { ok: false, error: badRequest("Each timer must be an object") };
    const extraTimerKey = hasOnlyKeys(item, TIMER_KEYS);
    if (extraTimerKey !== null) {
      return { ok: false, error: badRequest(`Unknown timer field: ${extraTimerKey}`) };
    }
    if (typeof item.timer_id !== "string" || !isValidDagId(item.timer_id)) {
      return { ok: false, error: badRequest("Invalid timer_id") };
    }
    if (timerIds.has(item.timer_id)) {
      return { ok: false, error: badRequest(`Duplicate timer_id: ${item.timer_id}`) };
    }
    if (!isNonNegativeSafeInt(item.duration_secs) || item.duration_secs === 0) {
      return { ok: false, error: badRequest("duration_secs must be a positive integer", "duration_must_be_positive") };
    }
    if (item.duration_secs > MAX_DAG_TIMER_SECS) {
      return { ok: false, error: badRequest("duration_secs exceeds 900 s cap", "duration_exceeds_max_900s") };
    }
    if (!isNonNegativeSafeInt(item.remaining_secs) || item.remaining_secs > MAX_DAG_TIMER_SECS) {
      return { ok: false, error: badRequest("remaining_secs exceeds 900 s cap", "duration_exceeds_max_900s") };
    }
    if (item.remaining_secs > item.duration_secs) {
      return { ok: false, error: badRequest("remaining_secs exceeds duration_secs") };
    }
    if (typeof item.active !== "boolean") {
      return { ok: false, error: badRequest("timer active flag must be a boolean") };
    }
    const wakeCheck = validateUniqueIdList(item.wake_on, MAX_DAG_WAKE_ON_IDS, "wake_on");
    if (!wakeCheck.ok) return { ok: false, error: badRequest(wakeCheck.message) };

    timerIds.add(item.timer_id);
    if (item.active) activeCount += 1;
    timers.push({
      timer_id: item.timer_id,
      duration_secs: item.duration_secs,
      remaining_secs: item.remaining_secs,
      wake_on: wakeCheck.ids,
      active: item.active,
    });
  }

  if (activeCount > MAX_DAG_ACTIVE_TIMERS) {
    return {
      ok: false,
      error: badRequest(
        `active timers exceed ${MAX_DAG_ACTIVE_TIMERS} cap`,
        "parallel_timer_limit_exceeded_32",
      ),
    };
  }

  const subtaskMap = new Map<string, DagSubtaskWire>();
  const subtasks: DagSubtaskWire[] = [];
  for (const item of raw.subtasks) {
    if (!isPlainObject(item)) return { ok: false, error: badRequest("Each subtask must be an object") };
    const extraSubKey = hasOnlyKeys(item, SUBTASK_KEYS);
    if (extraSubKey !== null) {
      return { ok: false, error: badRequest(`Unknown subtask field: ${extraSubKey}`) };
    }
    if (typeof item.subtask_id !== "string" || !isValidDagId(item.subtask_id)) {
      return { ok: false, error: badRequest("Invalid subtask_id") };
    }
    if (subtaskMap.has(item.subtask_id)) {
      return { ok: false, error: badRequest(`Duplicate subtask_id: ${item.subtask_id}`) };
    }
    if (item.kind !== "dag_route" && item.kind !== "p2p_map_merge") {
      return { ok: false, error: badRequest("Unsupported subtask kind") };
    }
    if (!isNonNegativeSafeInt(item.priority) || item.priority > 0xffff_ffff) {
      return { ok: false, error: badRequest("priority must be a uint32") };
    }
    if (typeof item.interrupts_foreground !== "boolean" || typeof item.completed !== "boolean") {
      return { ok: false, error: badRequest("subtask boolean flags must be booleans") };
    }
    const depsCheck = validateUniqueIdList(item.depends_on, MAX_DAG_DEPS_PER_SUBTASK, "depends_on");
    if (!depsCheck.ok) return { ok: false, error: badRequest(depsCheck.message) };
    if (depsCheck.ids.includes(item.subtask_id)) {
      return { ok: false, error: badRequest("Subtask cannot depend on itself", "wait_dag_cycle_detected") };
    }
    const blockersCheck = validateUniqueIdList(
      item.blocked_by_timers,
      MAX_DAG_DEPS_PER_SUBTASK,
      "blocked_by_timers",
    );
    if (!blockersCheck.ok) return { ok: false, error: badRequest(blockersCheck.message) };

    const clean: DagSubtaskWire = {
      subtask_id: item.subtask_id,
      kind: item.kind,
      depends_on: depsCheck.ids,
      blocked_by_timers: blockersCheck.ids,
      priority: item.priority,
      interrupts_foreground: item.interrupts_foreground,
      completed: item.completed,
    };
    subtaskMap.set(clean.subtask_id, clean);
    subtasks.push(clean);
  }

  for (const s of subtasks) {
    for (const dep of s.depends_on) {
      if (!subtaskMap.has(dep)) {
        return { ok: false, error: badRequest(`Unknown depends_on reference: ${dep}`, "wait_dag_unknown_reference") };
      }
    }
    for (const tid of s.blocked_by_timers) {
      if (!timerIds.has(tid)) {
        return {
          ok: false,
          error: badRequest(`Unknown blocked_by_timers reference: ${tid}`, "wait_dag_unknown_reference"),
        };
      }
    }
  }

  // Bounded 3-color cycle check (<= 128 subtasks).
  const color = new Map<string, 0 | 1 | 2>();
  const sortedIds = Array.from(subtaskMap.keys()).sort();
  const visit = (id: string): boolean => {
    color.set(id, 1);
    const node = subtaskMap.get(id);
    if (node) {
      for (const dep of node.depends_on) {
        const state = color.get(dep) ?? 0;
        if (state === 1) return false;
        if (state === 0 && !visit(dep)) return false;
      }
    }
    color.set(id, 2);
    return true;
  };
  for (const id of sortedIds) {
    if ((color.get(id) ?? 0) === 0 && !visit(id)) {
      return { ok: false, error: badRequest("WaitDAG dependency cycle detected", "wait_dag_cycle_detected") };
    }
  }

  timers.sort((a, b) => (a.timer_id < b.timer_id ? -1 : a.timer_id > b.timer_id ? 1 : 0));
  subtasks.sort((a, b) => (a.subtask_id < b.subtask_id ? -1 : a.subtask_id > b.subtask_id ? 1 : 0));

  return {
    ok: true,
    snapshot: {
      schema: WAIT_STATE_SCHEMA_V1,
      session_id: raw.session_id,
      timers,
      subtasks,
    },
  };
}

/** Builds a validated `nexus.wait_state.v1` wire snapshot from preview timers/subtasks. */
export function buildSnapshotFromPreview(
  sessionId: string,
  timers: readonly WaitDagTimer[],
  subtasks: readonly WaitDagSubtask[],
): { ok: true; snapshot: WaitDagSnapshotWire } | { ok: false; error: GatewayClientError } {
  const candidate = {
    schema: WAIT_STATE_SCHEMA_V1,
    session_id: sessionId,
    timers: timers.map((t) => ({
      timer_id: t.timerId,
      duration_secs: t.durationSecs,
      remaining_secs: t.remainingSecs,
      wake_on: [...t.wakeOn].sort(),
      active: t.active,
    })),
    subtasks: subtasks.map((s) => ({
      subtask_id: s.subtaskId,
      kind: s.kind,
      depends_on: [...s.dependsOn].sort(),
      blocked_by_timers: [...s.blockedByTimers].sort(),
      priority: s.priority,
      interrupts_foreground: s.interruptsForeground,
      completed: s.completed,
    })),
  };
  return validateWaitDagSnapshot(candidate);
}

/** Converts a validated wire snapshot back into `WaitDagPhysicsModel` preview state. */
export function snapshotToPreviewState(snapshot: WaitDagSnapshotWire): {
  sessionId: string;
  timers: WaitDagTimer[];
  subtasks: WaitDagSubtask[];
} {
  return {
    sessionId: snapshot.session_id,
    timers: snapshot.timers.map((t) => ({
      timerId: t.timer_id,
      durationSecs: t.duration_secs,
      remainingSecs: t.remaining_secs,
      wakeOn: [...t.wake_on],
      active: t.active,
    })),
    subtasks: snapshot.subtasks.map((s) => ({
      subtaskId: s.subtask_id,
      kind: s.kind,
      dependsOn: [...s.depends_on],
      blockedByTimers: [...s.blocked_by_timers],
      priority: s.priority,
      interruptsForeground: s.interrupts_foreground,
      completed: s.completed,
    })),
  };
}

/** Builds a validated `POST /v1/agent/waits/dag/import` request (<= 64 KiB). */
export function buildWaitDagImportRequest(
  snapshot: unknown,
): BuiltJsonRequest | { ok: false; error: GatewayClientError } {
  const checked = validateWaitDagSnapshot(snapshot);
  if (!checked.ok) return checked;
  const body = JSON.stringify(checked.snapshot);
  const byteLength = UTF8_ENCODER.encode(body).byteLength;
  if (byteLength > MAX_DAG_ENVELOPE_BYTES) {
    return {
      ok: false,
      error: {
        kind: "too_large",
        status: 413,
        code: "too_large",
        message: "WaitDAG payload exceeds 64 KiB limit",
      },
    };
  }
  return {
    ok: true,
    method: "POST",
    path: WAIT_DAG_IMPORT_PATH,
    headers: { "Content-Type": "application/json" },
    body,
    byteLength,
  };
}

/** Builds a validated `GET /v1/agent/waits/dag/export?session_id=` request. */
export function buildWaitDagExportRequest(
  sessionId: string,
): BuiltExportRequest | { ok: false; error: GatewayClientError } {
  const checked = validateSessionId(sessionId);
  if (!checked.ok) return checked;
  return {
    ok: true,
    method: "GET",
    path: `${WAIT_DAG_EXPORT_PATH}?session_id=${encodeURIComponent(checked.sessionId)}`,
    sessionId: checked.sessionId,
  };
}

/** Builds a validated `POST /v1/governance/openlife-eval` request. */
export function buildOpenLifeEvalRequest(
  req: OpenLifeEvalRequestWire,
): BuiltJsonRequest | { ok: false; error: GatewayClientError } {
  if (typeof req.default_enabled !== "boolean") {
    return { ok: false, error: badRequest("default_enabled must be a boolean") };
  }
  if (!isNonNegativeSafeInt(req.wake_interval_secs)) {
    return { ok: false, error: badRequest("wake_interval_secs must be a non-negative integer") };
  }
  if (
    !isNonNegativeSafeInt(req.daily_spend_cap_micro_credits) ||
    req.daily_spend_cap_micro_credits > MAX_OPENLIFE_DAILY_CAP_MICRO
  ) {
    return {
      ok: false,
      error: badRequest(`daily_spend_cap_micro_credits must be in 0..${MAX_OPENLIFE_DAILY_CAP_MICRO}`),
    };
  }
  if (!isNonNegativeSafeInt(req.spent_today_micro_credits)) {
    return { ok: false, error: badRequest("spent_today_micro_credits must be a non-negative integer") };
  }
  if (!isNonNegativeSafeInt(req.proposed_spend_micro_credits)) {
    return { ok: false, error: badRequest("proposed_spend_micro_credits must be a non-negative integer") };
  }
  const tokens = req.unsolicited_tokens ?? [];
  if (tokens.length > MAX_QUARANTINED_TOKENS) {
    return { ok: false, error: badRequest(`unsolicited_tokens exceeds ${MAX_QUARANTINED_TOKENS} cap`) };
  }
  const cleanTokens = tokens.map((t) => sanitizeText(t, "")).filter((t) => t.length > 0 && t.length <= MAX_DAG_ID_LEN);
  const payload: OpenLifeEvalRequestWire = {
    default_enabled: req.default_enabled,
    wake_interval_secs: req.wake_interval_secs,
    daily_spend_cap_micro_credits: req.daily_spend_cap_micro_credits,
    spent_today_micro_credits: req.spent_today_micro_credits,
    proposed_spend_micro_credits: req.proposed_spend_micro_credits,
    captcha_encountered: Boolean(req.captcha_encountered),
    unsolicited_tokens: cleanTokens,
    attempt_auto_claim_unsolicited: Boolean(req.attempt_auto_claim_unsolicited),
  };
  const body = JSON.stringify(payload);
  return {
    ok: true,
    method: "POST",
    path: OPENLIFE_EVAL_PATH,
    headers: { "Content-Type": "application/json" },
    body,
    byteLength: UTF8_ENCODER.encode(body).byteLength,
  };
}

/** Builds a validated `POST /v1/governance/canary-probe` request. */
export function buildCanaryProbeRequest(
  req: CanaryProbeRequestWire,
): BuiltJsonRequest | { ok: false; error: GatewayClientError } {
  if (!isValidDagId(req.service_id)) {
    return { ok: false, error: badRequest("Invalid service_id") };
  }
  if (!isValidDagId(req.last_known_good)) {
    return { ok: false, error: badRequest("Invalid last_known_good") };
  }
  if (!isValidDagId(req.probe.candidate_version)) {
    return { ok: false, error: badRequest("Invalid candidate_version") };
  }
  const maxFailed = req.max_failed_probes ?? MAX_CANARY_FAILED_PROBES;
  if (!isNonNegativeSafeInt(maxFailed) || maxFailed < 1 || maxFailed > MAX_CANARY_FAILED_PROBES) {
    return { ok: false, error: badRequest(`max_failed_probes must be in 1..${MAX_CANARY_FAILED_PROBES}`) };
  }
  const maxDrift = req.max_drift ?? 0.15;
  if (typeof maxDrift !== "number" || !Number.isFinite(maxDrift) || maxDrift <= 0 || maxDrift > MAX_CANARY_DRIFT) {
    return { ok: false, error: badRequest(`max_drift must be finite in (0, ${MAX_CANARY_DRIFT}]`) };
  }
  if (!isNonNegativeSafeInt(req.probe.status_code) || req.probe.status_code > 599) {
    return { ok: false, error: badRequest("status_code must be in 0..599") };
  }
  if (typeof req.probe.drift_score !== "number" || !Number.isFinite(req.probe.drift_score) || req.probe.drift_score < 0) {
    return { ok: false, error: badRequest("drift_score must be a finite number >= 0") };
  }
  const body = JSON.stringify({
    service_id: req.service_id,
    last_known_good: req.last_known_good,
    max_failed_probes: maxFailed,
    max_drift: maxDrift,
    probe: {
      candidate_version: req.probe.candidate_version,
      status_code: req.probe.status_code,
      drift_score: req.probe.drift_score,
      has_nan: Boolean(req.probe.has_nan),
    },
  });
  return {
    ok: true,
    method: "POST",
    path: CANARY_PROBE_PATH,
    headers: { "Content-Type": "application/json" },
    body,
    byteLength: UTF8_ENCODER.encode(body).byteLength,
  };
}

/** Builds a validated `POST /v1/governance/residency-hhi` request. */
export function buildResidencyHhiRequest(
  req: ResidencyHhiRequestWire,
): BuiltJsonRequest | { ok: false; error: GatewayClientError } {
  const validTier = (t: unknown): t is ResidencyTierWire =>
    t === "private" || t === "trusted" || t === "public";
  if (!validTier(req.data_residency) || !validTier(req.target_residency)) {
    return { ok: false, error: badRequest("Invalid residency tier") };
  }
  const shares = req.provider_shares ?? [];
  if (shares.length > MAX_PROVIDER_SHARES) {
    return { ok: false, error: badRequest(`provider_shares exceeds ${MAX_PROVIDER_SHARES} cap`) };
  }
  if (!shares.every((s) => typeof s === "number" && Number.isFinite(s) && s >= 0)) {
    return { ok: false, error: badRequest("provider_shares must be finite numbers >= 0") };
  }
  const body = JSON.stringify({
    data_residency: req.data_residency,
    target_residency: req.target_residency,
    allow_public_fallback: Boolean(req.allow_public_fallback),
    provider_shares: [...shares],
  });
  return {
    ok: true,
    method: "POST",
    path: RESIDENCY_HHI_PATH,
    headers: { "Content-Type": "application/json" },
    body,
    byteLength: UTF8_ENCODER.encode(body).byteLength,
  };
}

function extractErrorFields(payload: unknown): { code?: string; message?: string } {
  let obj: unknown = payload;
  if (typeof payload === "string") {
    try {
      obj = JSON.parse(payload);
    } catch {
      return { message: payload };
    }
  }
  if (!isPlainObject(obj)) return {};
  const inner = obj.error;
  if (isPlainObject(inner)) {
    return {
      code: typeof inner.code === "string" ? sanitizeText(inner.code, "") : undefined,
      message: typeof inner.message === "string" ? sanitizeText(inner.message, "") : undefined,
    };
  }
  if (typeof inner === "string") {
    return { message: sanitizeText(inner, "") };
  }
  return {
    code: typeof obj.code === "string" ? sanitizeText(obj.code, "") : undefined,
    message: typeof obj.message === "string" ? sanitizeText(obj.message, "") : undefined,
  };
}

/**
 * Maps gateway HTTP status codes to structured UI errors.
 * SECURITY (CWE-203, CWE-639): HTTP 404 ALWAYS returns the uniform
 * "Session not found" message regardless of response body.
 */
export function mapGatewayHttpError(
  status: number,
  payload?: unknown,
  retryAfter?: unknown,
): GatewayClientError {
  if (status === 404) {
    return {
      kind: "not_found",
      status: 404,
      code: "not_found",
      message: UNIFORM_NOT_FOUND_MESSAGE,
    };
  }
  const fields = extractErrorFields(payload);
  if (status === 401) {
    return {
      kind: "unauthorized",
      status: 401,
      code: "unauthorized",
      message: "Authentication required",
    };
  }
  if (status === 413) {
    return {
      kind: "too_large",
      status: 413,
      code: "too_large",
      message: "WaitDAG payload exceeds 64 KiB limit",
    };
  }
  if (status === 429) {
    const retryAfterSecs = parseRetryAfter(retryAfter);
    return {
      kind: "rate_limited",
      status: 429,
      code: fields.code || "wait_dag_limit_exceeded",
      message: retryAfterSecs
        ? `Rate or limit exceeded; retry after ${retryAfterSecs}s`
        : sanitizeText(fields.message, "Rate or limit exceeded"),
      ...(retryAfterSecs !== undefined ? { retryAfterSecs } : {}),
    };
  }
  if (status === 400) {
    return {
      kind: "bad_request",
      status: 400,
      code: fields.code || "bad_request",
      message: sanitizeText(fields.message, "Invalid request"),
    };
  }
  return {
    kind: "http_error",
    status,
    code: fields.code || `http_${status}`,
    message: sanitizeText(fields.message, `Gateway returned HTTP ${status}`),
  };
}

/**
 * Classifies a Tauri IPC `Outcome` error string into a structured GatewayClientError.
 * Handles missing bridge / unregistered Rust command cleanly in standalone preview mode.
 */
export function mapIpcOutcomeError(errorText: string): GatewayClientError {
  const clean = sanitizeText(errorText, "Gateway request failed");
  const lower = clean.toLowerCase();
  if (
    lower.includes("__tauri_internals__") ||
    lower.includes("reading 'invoke'") ||
    lower.includes('reading "invoke"') ||
    lower.includes("not connected") ||
    (lower.includes("command ") && lower.includes("not found"))
  ) {
    return {
      kind: "unavailable",
      status: 0,
      code: "gateway_ipc_unavailable",
      message: IPC_UNAVAILABLE_MESSAGE,
    };
  }
  if (/\b404\b/.test(clean) || lower.includes("not_found") || lower.includes("session not found")) {
    return mapGatewayHttpError(404);
  }
  if (/\b401\b/.test(clean) || lower.includes("unauthorized")) {
    return mapGatewayHttpError(401);
  }
  if (/\b413\b/.test(clean) || lower.includes("too_large") || lower.includes("request too large")) {
    return mapGatewayHttpError(413);
  }
  if (/\b429\b/.test(clean) || lower.includes("limit_exceeded") || lower.includes("rate limit")) {
    const retryMatch = /retry[_ -]?after[:=\s]+(\d+)/i.exec(clean);
    return mapGatewayHttpError(429, clean, retryMatch ? retryMatch[1] : undefined);
  }
  if (/\b400\b/.test(clean) || lower.includes("bad_request")) {
    return mapGatewayHttpError(400, clean);
  }
  return {
    kind: "http_error",
    status: 0,
    code: "ipc_error",
    message: clean,
  };
}

const EXPECTED_CHAIN_IDS = new Set(DUAL_LEDGER_CHAINS.map((c) => c.id));
const EXPECTED_EXCHANGE_IDS = new Set(DUAL_LEDGER_EXCHANGES.map((e) => e.id));
const DUAL_LEDGER_KEYS = new Set([
  "supported_chains",
  "supported_exchanges",
  "receipt_count",
  "receipts",
  "utilization_rho",
  "free_os_ram_mib",
]);

function decodeBodyWithCap(
  raw: unknown,
  maxBytes: number,
  capLabel: string,
): { ok: true; value: unknown } | { ok: false; error: GatewayClientError } {
  if (typeof raw !== "string") return { ok: true, value: raw };
  if (raw.length === 0) return { ok: false, error: invalidResponse("Empty gateway response") };
  if (UTF8_ENCODER.encode(raw).byteLength > maxBytes) {
    return { ok: false, error: invalidResponse(`Gateway response exceeds ${capLabel} cap`) };
  }
  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch {
    return { ok: false, error: invalidResponse("Malformed JSON in gateway response") };
  }
}

function decodeBody(raw: unknown): { ok: true; value: unknown } | { ok: false; error: GatewayClientError } {
  return decodeBodyWithCap(raw, MAX_DAG_ENVELOPE_BYTES, "64 KiB");
}

function checkUniqueRegistry(
  raw: unknown,
  expected: ReadonlySet<string>,
  label: string,
): { ok: true; items: string[]; parityOk: boolean } | { ok: false; error: GatewayClientError } {
  if (!isStringArray(raw)) {
    return { ok: false, error: invalidResponse(`${label} must be an array of strings`) };
  }
  if (raw.length > 128) {
    return { ok: false, error: invalidResponse(`${label} exceeds 128-entry cap`) };
  }
  const seen = new Set<string>();
  const items: string[] = [];
  for (const item of raw) {
    const clean = item.trim().toLowerCase();
    if (clean.length === 0 || clean.length > 64 || seen.has(clean)) {
      return { ok: false, error: invalidResponse(`${label} contains invalid or duplicate entry`) };
    }
    seen.add(clean);
    items.push(clean);
  }
  const parityOk = seen.size === expected.size && Array.from(expected).every((id) => seen.has(id));
  return { ok: true, items, parityOk };
}

/** Builds a validated `GET /v1/p2p/ledger/dual` manual-sync request (zero polling, CCR-5). */
export function buildDualLedgerRequest(): BuiltGetRequest {
  return { ok: true, method: "GET", path: DUAL_LEDGER_PATH };
}

/**
 * Validates a `GET /v1/p2p/ledger/dual` HTTP response:
 * - Enforces exact 13-chain / 12-exchange parity against dualLedger.ts.
 * - Sums admin-visible receipt deltas with BigInt (zero floating-point drift).
 * - Flags optional utilization_rho >= 0.8 (load-shed) and free_os_ram_mib < 1024 (FLM-05).
 * - Rejects unknown keys, oversized receipt lists (> 2000), and malformed receipt shapes.
 */
export function parseDualLedgerResponse(
  status: number,
  body: unknown,
  retryAfter?: unknown,
): GatewayResult<DualLedgerSyncResult> {
  if (status !== 200) {
    return { ok: false, error: mapGatewayHttpError(status, body, retryAfter) };
  }
  const decoded = decodeBodyWithCap(body, MAX_DUAL_LEDGER_RESPONSE_BYTES, "2 MiB");
  if (!decoded.ok) return decoded;
  const obj = decoded.value;
  if (!isPlainObject(obj)) {
    return { ok: false, error: invalidResponse("Dual ledger response must be an object") };
  }
  const extraKey = hasOnlyKeys(obj, DUAL_LEDGER_KEYS);
  if (extraKey !== null) {
    return { ok: false, error: invalidResponse(`Unknown dual ledger field: ${extraKey}`) };
  }
  const chains = checkUniqueRegistry(obj.supported_chains, EXPECTED_CHAIN_IDS, "supported_chains");
  if (!chains.ok) return chains;
  if (!chains.parityOk) {
    return {
      ok: false,
      error: invalidResponse(`Dual ledger chain parity mismatch: expected exact ${EXPECTED_CHAIN_IDS.size} chains`),
    };
  }
  const exchanges = checkUniqueRegistry(obj.supported_exchanges, EXPECTED_EXCHANGE_IDS, "supported_exchanges");
  if (!exchanges.ok) return exchanges;
  if (!exchanges.parityOk) {
    return {
      ok: false,
      error: invalidResponse(`Dual ledger exchange parity mismatch: expected exact ${EXPECTED_EXCHANGE_IDS.size} exchanges`),
    };
  }
  if (!isNonNegativeSafeInt(obj.receipt_count)) {
    return { ok: false, error: invalidResponse("receipt_count must be a non-negative integer") };
  }

  let receiptsAdminVisible = false;
  const receipts: DualReceipt[] = [];
  let totalCreditsDelta = 0n;
  let totalCryptoMicroUsd = 0n;

  if ("receipts" in obj && obj.receipts !== undefined) {
    receiptsAdminVisible = true;
    if (obj.receipts !== null) {
      if (!Array.isArray(obj.receipts)) {
        return { ok: false, error: invalidResponse("receipts must be an array or null") };
      }
      if (obj.receipts.length > MAX_DUAL_LEDGER_RECEIPTS) {
        return { ok: false, error: invalidResponse(`receipts exceeds ${MAX_DUAL_LEDGER_RECEIPTS} cap`) };
      }
      const seenIds = new Set<string>();
      for (const item of obj.receipts) {
        if (!isPlainObject(item)) {
          return { ok: false, error: invalidResponse("Each receipt must be an object") };
        }
        const candidate = item as unknown as DualReceipt;
        const shape = validateReceiptShape(candidate);
        if (!shape.ok) {
          return { ok: false, error: invalidResponse(`Invalid receipt in response: ${shape.error}`) };
        }
        if (seenIds.has(candidate.receipt_id)) {
          return { ok: false, error: invalidResponse(`Duplicate receipt_id in response: ${candidate.receipt_id}`) };
        }
        seenIds.add(candidate.receipt_id);
        totalCreditsDelta += BigInt(candidate.credits_delta);
        totalCryptoMicroUsd += BigInt(candidate.crypto_micro_usd);
        receipts.push({
          receipt_id: candidate.receipt_id,
          mode: candidate.mode,
          provider_pubkey_hex: candidate.provider_pubkey_hex,
          consumer_pubkey_hex: candidate.consumer_pubkey_hex,
          prompt_tokens: candidate.prompt_tokens,
          completion_tokens: candidate.completion_tokens,
          credits_delta: candidate.credits_delta,
          crypto_micro_usd: candidate.crypto_micro_usd,
          ...(typeof candidate.chain === "string" && candidate.chain ? { chain: candidate.chain } : {}),
          ...(typeof candidate.exchange === "string" && candidate.exchange ? { exchange: candidate.exchange } : {}),
          ...(typeof candidate.tx_hash === "string" && candidate.tx_hash ? { tx_hash: candidate.tx_hash } : {}),
          provider_sig_hex: candidate.provider_sig_hex,
          consumer_sig_hex: candidate.consumer_sig_hex,
        });
      }
    }
  }

  let utilizationRho: number | null = null;
  if ("utilization_rho" in obj && obj.utilization_rho !== undefined && obj.utilization_rho !== null) {
    if (typeof obj.utilization_rho !== "number" || !Number.isFinite(obj.utilization_rho) || obj.utilization_rho < 0) {
      return { ok: false, error: invalidResponse("utilization_rho must be a finite number >= 0") };
    }
    utilizationRho = obj.utilization_rho;
  }

  let freeOsRamMiB: number | null = null;
  if ("free_os_ram_mib" in obj && obj.free_os_ram_mib !== undefined && obj.free_os_ram_mib !== null) {
    if (!isNonNegativeSafeInt(obj.free_os_ram_mib)) {
      return { ok: false, error: invalidResponse("free_os_ram_mib must be a non-negative integer") };
    }
    freeOsRamMiB = obj.free_os_ram_mib;
  }

  return {
    ok: true,
    value: {
      supportedChains: chains.items,
      supportedExchanges: exchanges.items,
      chainParityOk: chains.parityOk,
      exchangeParityOk: exchanges.parityOk,
      chainCount: BigInt(chains.items.length),
      exchangeCount: BigInt(exchanges.items.length),
      receiptCount: obj.receipt_count,
      receiptsAdminVisible,
      receipts,
      totalCreditsDelta,
      totalCryptoMicroUsd,
      freeByDefault: true,
      defaultWallets: 0,
      utilizationRho,
      rhoLoadShed: utilizationRho !== null && utilizationRho >= DUAL_LEDGER_RHO_SHED_THRESHOLD,
      freeOsRamMiB,
      flm05LowRam: freeOsRamMiB !== null && freeOsRamMiB < DUAL_LEDGER_MIN_FREE_RAM_MIB,
    },
  };
}

/** Validates a `POST /v1/agent/waits/dag/import` HTTP response. */
export function parseWaitDagImportResponse(
  status: number,
  body: unknown,
  retryAfter?: unknown,
): GatewayResult<WaitDagImportResponseWire> {
  if (status !== 200) {
    return { ok: false, error: mapGatewayHttpError(status, body, retryAfter) };
  }
  const decoded = decodeBody(body);
  if (!decoded.ok) return decoded;
  const obj = decoded.value;
  if (!isPlainObject(obj)) return { ok: false, error: invalidResponse("Import response must be an object") };
  if (obj.ok !== true || obj.schema !== WAIT_STATE_SCHEMA_V1) {
    return { ok: false, error: invalidResponse("Import response missing ok=true or nexus.wait_state.v1 schema") };
  }
  if (typeof obj.session_id !== "string" || !isValidDagId(obj.session_id)) {
    return { ok: false, error: invalidResponse("Import response contains invalid session_id") };
  }
  if (obj.interrupts_foreground !== false) {
    return { ok: false, error: invalidResponse("Import response violated non-interrupting invariant") };
  }
  const snapCheck = validateWaitDagSnapshot(obj.snapshot);
  if (!snapCheck.ok) return { ok: false, error: invalidResponse(snapCheck.error.message) };
  if (snapCheck.snapshot.session_id !== obj.session_id) {
    return { ok: false, error: invalidResponse("Import response session_id mismatch") };
  }
  const sched = obj.schedule;
  if (
    !isPlainObject(sched) ||
    (sched.selected_subtask_id !== null && typeof sched.selected_subtask_id !== "string") ||
    !isNonNegativeSafeInt(sched.active_timer_count) ||
    !isNonNegativeSafeInt(sched.skipped_interrupting) ||
    !isStringArray(sched.ready_subtask_ids)
  ) {
    return { ok: false, error: invalidResponse("Import response contains malformed schedule") };
  }
  return {
    ok: true,
    value: {
      ok: true,
      session_id: obj.session_id,
      schema: WAIT_STATE_SCHEMA_V1,
      snapshot: snapCheck.snapshot,
      schedule: {
        selected_subtask_id: sched.selected_subtask_id,
        active_timer_count: sched.active_timer_count,
        skipped_interrupting: sched.skipped_interrupting,
        ready_subtask_ids: [...sched.ready_subtask_ids],
      },
      interrupts_foreground: false,
    },
  };
}

/** Validates a `GET /v1/agent/waits/dag/export?session_id=` HTTP response (raw WaitDAGSnapshot). */
export function parseWaitDagExportResponse(
  status: number,
  body: unknown,
  retryAfter?: unknown,
): GatewayResult<WaitDagSnapshotWire> {
  if (status !== 200) {
    return { ok: false, error: mapGatewayHttpError(status, body, retryAfter) };
  }
  const decoded = decodeBody(body);
  if (!decoded.ok) return decoded;
  const checked = validateWaitDagSnapshot(decoded.value);
  if (!checked.ok) return { ok: false, error: invalidResponse(checked.error.message) };
  return { ok: true, value: checked.snapshot };
}

/** Validates a `POST /v1/governance/openlife-eval` HTTP response. */
export function parseOpenLifeEvalResponse(
  status: number,
  body: unknown,
  retryAfter?: unknown,
): GatewayResult<OpenLifeEvalResultWire> {
  if (status !== 200) {
    return { ok: false, error: mapGatewayHttpError(status, body, retryAfter) };
  }
  const decoded = decodeBody(body);
  if (!decoded.ok) return decoded;
  const obj = decoded.value;
  if (!isPlainObject(obj) || obj.ok !== true || !isPlainObject(obj.evaluation)) {
    return { ok: false, error: invalidResponse("OpenLife response missing evaluation object") };
  }
  const ev = obj.evaluation;
  if (
    typeof ev.allowed !== "boolean" ||
    typeof ev.state !== "string" ||
    typeof ev.reason !== "string" ||
    typeof ev.requires_human !== "boolean" ||
    !isNonNegativeSafeInt(ev.effective_wake_secs) ||
    !isNonNegativeSafeInt(ev.remaining_daily_micro_credits) ||
    typeof ev.auto_claimed !== "boolean" ||
    !isStringArray(ev.quarantined_tokens)
  ) {
    return { ok: false, error: invalidResponse("OpenLife response contains invalid evaluation fields") };
  }
  if (ev.auto_claimed !== false) {
    return { ok: false, error: invalidResponse("OpenLife invariant violated: auto_claimed must be false") };
  }
  return {
    ok: true,
    value: {
      allowed: ev.allowed,
      state: sanitizeText(ev.state, "unknown"),
      reason: sanitizeText(ev.reason, ""),
      requires_human: ev.requires_human,
      effective_wake_secs: ev.effective_wake_secs,
      remaining_daily_micro_credits: ev.remaining_daily_micro_credits,
      auto_claimed: false,
      quarantined_tokens: ev.quarantined_tokens.map((t) => sanitizeText(t, "")).filter(Boolean),
    },
  };
}

/** Validates a `POST /v1/governance/canary-probe` HTTP response. */
export function parseCanaryProbeResponse(
  status: number,
  body: unknown,
  retryAfter?: unknown,
): GatewayResult<CanaryDecisionWire> {
  if (status !== 200) {
    return { ok: false, error: mapGatewayHttpError(status, body, retryAfter) };
  }
  const decoded = decodeBody(body);
  if (!decoded.ok) return decoded;
  const obj = decoded.value;
  if (!isPlainObject(obj) || obj.ok !== true || !isPlainObject(obj.decision)) {
    return { ok: false, error: invalidResponse("Canary response missing decision object") };
  }
  const d = obj.decision;
  if (
    typeof d.service_id !== "string" ||
    typeof d.active_version !== "string" ||
    typeof d.candidate_version !== "string" ||
    typeof d.last_known_good !== "string" ||
    !isNonNegativeSafeInt(d.failed_probes) ||
    !isNonNegativeSafeInt(d.max_failed_probes) ||
    !isNonNegativeSafeInt(d.probe_seq) ||
    typeof d.demoted !== "boolean" ||
    typeof d.state !== "string" ||
    typeof d.receipt_sha256 !== "string" ||
    !SHA256_HEX_RE.test(d.receipt_sha256)
  ) {
    return { ok: false, error: invalidResponse("Canary response contains invalid decision fields") };
  }
  return {
    ok: true,
    value: {
      service_id: sanitizeText(d.service_id, ""),
      active_version: sanitizeText(d.active_version, ""),
      candidate_version: sanitizeText(d.candidate_version, ""),
      last_known_good: sanitizeText(d.last_known_good, ""),
      failed_probes: d.failed_probes,
      max_failed_probes: d.max_failed_probes,
      probe_seq: d.probe_seq,
      demoted: d.demoted,
      state: sanitizeText(d.state, "unknown"),
      ...(typeof d.trigger_reason === "string" && d.trigger_reason
        ? { trigger_reason: sanitizeText(d.trigger_reason, "") }
        : {}),
      receipt_sha256: d.receipt_sha256,
    },
  };
}

/** Validates a `POST /v1/governance/residency-hhi` HTTP response. */
export function parseResidencyHhiResponse(
  status: number,
  body: unknown,
  retryAfter?: unknown,
): GatewayResult<ResidencyHhiResultWire> {
  if (status !== 200) {
    return { ok: false, error: mapGatewayHttpError(status, body, retryAfter) };
  }
  const decoded = decodeBody(body);
  if (!decoded.ok) return decoded;
  const obj = decoded.value;
  if (!isPlainObject(obj) || obj.ok !== true || !isPlainObject(obj.evaluation)) {
    return { ok: false, error: invalidResponse("Residency response missing evaluation object") };
  }
  const ev = obj.evaluation;
  const validTier = (t: unknown): t is ResidencyTierWire =>
    t === "private" || t === "trusted" || t === "public";
  if (
    typeof ev.allowed !== "boolean" ||
    !validTier(ev.data_residency) ||
    !validTier(ev.target_residency) ||
    typeof ev.reason !== "string" ||
    typeof ev.hhi !== "number" ||
    !Number.isFinite(ev.hhi) ||
    typeof ev.hhi_threshold !== "number" ||
    !Number.isFinite(ev.hhi_threshold) ||
    typeof ev.hhi_alert !== "boolean" ||
    typeof ev.hhi_status !== "string" ||
    !isStringArray(ev.alerts) ||
    typeof ev.policy_digest_sha256 !== "string" ||
    !SHA256_HEX_RE.test(ev.policy_digest_sha256)
  ) {
    return { ok: false, error: invalidResponse("Residency response contains invalid evaluation fields") };
  }
  return {
    ok: true,
    value: {
      allowed: ev.allowed,
      data_residency: ev.data_residency,
      target_residency: ev.target_residency,
      reason: sanitizeText(ev.reason, ""),
      hhi: ev.hhi,
      hhi_threshold: ev.hhi_threshold,
      hhi_alert: ev.hhi_alert,
      hhi_status: sanitizeText(ev.hhi_status, "unmeasured"),
      alerts: ev.alerts.map((a) => sanitizeText(a, "")).filter(Boolean),
      policy_digest_sha256: ev.policy_digest_sha256,
    },
  };
}

/**
 * Unwraps an `ipc.ts` `Outcome<GatewayHttpReply | unknown>` and parses the payload
 * with the route-specific strict validator, preserving uniform 404 handling and
 * clean standalone-preview degradation.
 */
export async function invokeGatewayRoute<T>(
  callIpc: () => Promise<{ ok: true; value: unknown } | { ok: false; error: string }>,
  parse: (status: number, body: unknown, retryAfter?: unknown) => GatewayResult<T>,
): Promise<GatewayResult<T>> {
  let outcome: { ok: true; value: unknown } | { ok: false; error: string };
  try {
    outcome = await callIpc();
  } catch (err) {
    return { ok: false, error: mapIpcOutcomeError(String(err)) };
  }
  if (!outcome.ok) {
    return { ok: false, error: mapIpcOutcomeError(outcome.error) };
  }
  const value = outcome.value;
  if (
    isPlainObject(value) &&
    typeof value.status === "number" &&
    "body" in value
  ) {
    const retry = "retry_after_secs" in value ? value.retry_after_secs : value.retry_after;
    return parse(value.status, value.body, retry);
  }
  return parse(200, value);
}

/**
 * Unwraps a picker-first checkpoint file IPC command (`Outcome<WaitDagCheckpointFileReply>`),
 * handling user cancellation cleanly, preserving uniform HTTP 404 responses, and keeping all
 * filesystem paths out of the webview (`CCR-3`, `CWE-22`, `CWE-209`).
 */
export async function invokeCheckpointFileRoute<T>(
  callIpc: () => Promise<{ ok: true; value: unknown } | { ok: false; error: string }>,
  parse: (status: number, body: unknown, retryAfter?: unknown) => GatewayResult<T>,
): Promise<CheckpointFileResult<T>> {
  let outcome: { ok: true; value: unknown } | { ok: false; error: string };
  try {
    outcome = await callIpc();
  } catch (err) {
    return { ok: false, error: mapIpcOutcomeError(String(err)) };
  }
  if (!outcome.ok) {
    return { ok: false, error: mapIpcOutcomeError(outcome.error) };
  }
  const value = outcome.value;
  if (!isPlainObject(value) || typeof value.cancelled !== "boolean") {
    return { ok: false, error: invalidResponse("Malformed checkpoint file IPC reply") };
  }
  if (value.cancelled) {
    return { ok: true, cancelled: true };
  }
  const reply = value.reply;
  if (!isPlainObject(reply) || typeof reply.status !== "number" || !("body" in reply)) {
    return { ok: false, error: invalidResponse("Missing checkpoint gateway reply envelope") };
  }
  const retry = "retry_after_secs" in reply ? reply.retry_after_secs : reply.retry_after;
  const parsed = parse(reply.status, reply.body, retry);
  if (!parsed.ok) return parsed;
  return { ok: true, cancelled: false, value: parsed.value };
}
