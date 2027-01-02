/**
 * components/WaitDagPhysicsModel.ts -- Pure TypeScript state/physics helpers for
 * WaitDagPhysicsCard.tsx (WAIT-06..08, NXH-PROD-03/04, NXH-CON-03/07).
 *
 * Parity: matches Go internal/waitboard/dag.go, internal/physicstelem/telemetry.go,
 * and internal/paydual/paydual.go constants (<= 900 s, <= 32 timers, <= 128 subtasks,
 * M/G/1 c_s^2 = 5.06, rho >= 0.8 shed, FLM-05 1024 MiB RAM floor, NVMe 16 GiB floor,
 * Dory 2.0 k-pool isolation, and DualLedger 13 chains / 12 exchanges free-by-default).
 *
 * Security:
 *   - Pure deterministic preview helpers with no DOM, network, wallet, or key access.
 *   - Strict numeric/ID bounds prevent runaway timers or non-finite UI metrics (CWE-20, CWE-400).
 *   - Uses BigInt for 4-bucket KV summation to match overflow-safe uint64 accounting (CWE-190).
 */
import { DUAL_LEDGER_CHAINS, DUAL_LEDGER_EXCHANGES } from "../dualLedger.ts";

export const TIMER_PRESETS_SECS = [15, 30, 60, 300, 900] as const;
export type TimerPresetSecs = (typeof TIMER_PRESETS_SECS)[number];

export const MAX_TIMER_SECS = 900;
export const MAX_PARALLEL_TIMERS = 32;
export const MAX_SUBTASKS = 128;
export const DEFAULT_MG1_CS2 = 5.06;
export const RHO_LOAD_SHED_THRESHOLD = 0.8;
export const MIN_FREE_OS_RAM_MIB = 1024;
export const MIN_NVME_FREE_GIB = 16;
export const DEFAULT_MAX_HHI = 0.25;
export const MAX_RETRY_AFTER_SECS = 60;

export const WAKE_EVENT_PRESETS = [
  "ci_build_done",
  "scrape_ready",
  "peer_quorum_ready",
  "user_abort",
] as const;

export const DUAL_LEDGER_COUNTS = {
  chains: DUAL_LEDGER_CHAINS.length,
  exchanges: DUAL_LEDGER_EXCHANGES.length,
  freeByDefault: true,
  defaultWallets: 0,
  autoPayDefault: false,
} as const;

export type SubtaskKind = "dag_route" | "p2p_map_merge";

export interface WaitDagTimer {
  timerId: string;
  durationSecs: number;
  remainingSecs: number;
  wakeOn: string[];
  active: boolean;
}

export interface WaitDagSubtask {
  subtaskId: string;
  kind: SubtaskKind;
  dependsOn: string[];
  blockedByTimers: string[];
  priority: number;
  interruptsForeground: boolean;
  completed: boolean;
}

export interface WaitDagDecision {
  selectedSubtaskId: string | null;
  activeTimerCount: number;
  skippedInterrupting: number;
  readySubtaskIds: string[];
}

export interface KvBucketsBytes {
  weights: bigint;
  ssm: bigint;
  hotKv: bigint;
  coldSsd: bigint;
}

export interface PhysicsPreviewInput {
  utilizationRho: number;
  cs2?: number;
  meanServiceMs?: number;
  freeOsRamMiB: number;
  nvmeFreeGiB: number;
  loopCountsInBatch: number[];
  kvBuckets: KvBucketsBytes;
  providerShares?: number[];
  flowInGbPerDay?: number;
  flowOutGbPerDay?: number;
}

export interface PhysicsPreviewResult {
  utilizationRho: number;
  cs2: number;
  queueWaitFactor: number | null;
  queueWaitMs: number | null;
  saturated: boolean;
  loadShed429: boolean;
  retryAfterSecs: number;
  hhi: number;
  hhiConcentrated: boolean;
  totalKvBytes: bigint;
  flm05Paused: boolean;
  nvmeThrottle: boolean;
  kPoolHomogeneous: boolean;
  poolK: number;
  netFlowGbPerDay: number | null;
  admitted: boolean;
  alerts: string[];
}

export function isValidTimerId(id: string): boolean {
  if (!id || id.length > 128) return false;
  for (let i = 0; i < id.length; i += 1) {
    const c = id.charCodeAt(i);
    const alpha = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    const digit = c >= 48 && c <= 57;
    if (!alpha && !digit && c !== 45 && c !== 95 && c !== 46) return false;
  }
  return true;
}

export function formatDurationLabel(secs: number): string {
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const rem = secs % 60;
  return rem === 0 ? `${mins}m` : `${mins}m ${rem}s`;
}

export function addParallelTimer(
  timers: readonly WaitDagTimer[],
  next: WaitDagTimer,
): { ok: true; timers: WaitDagTimer[] } | { ok: false; error: string } {
  if (!isValidTimerId(next.timerId)) {
    return { ok: false, error: "invalid_timer_id" };
  }
  if (!Number.isInteger(next.durationSecs) || next.durationSecs <= 0) {
    return { ok: false, error: "duration_must_be_positive" };
  }
  if (next.durationSecs > MAX_TIMER_SECS || next.remainingSecs > MAX_TIMER_SECS) {
    return { ok: false, error: "duration_exceeds_max_900s" };
  }
  if (next.remainingSecs < 0 || next.remainingSecs > next.durationSecs) {
    return { ok: false, error: "remaining_exceeds_duration" };
  }
  if (timers.some((t) => t.timerId === next.timerId)) {
    return { ok: false, error: "duplicate_timer_id" };
  }
  const activeCount = timers.filter((t) => t.active).length;
  if (next.active && activeCount >= MAX_PARALLEL_TIMERS) {
    return { ok: false, error: "parallel_timer_limit_exceeded_32" };
  }
  return {
    ok: true,
    timers: [...timers, { ...next, wakeOn: [...next.wakeOn].sort() }],
  };
}

export function triggerWakeEvent(
  timers: readonly WaitDagTimer[],
  eventId: string,
): { timers: WaitDagTimer[]; wokenTimerIds: string[] } {
  const woken: string[] = [];
  const updated = timers.map((t) => {
    if (t.active && t.wakeOn.includes(eventId)) {
      woken.push(t.timerId);
      return { ...t, active: false, remainingSecs: 0 };
    }
    return t;
  });
  woken.sort();
  return { timers: updated, wokenTimerIds: woken };
}

export function scheduleNonInterruptingSubtask(
  timers: readonly WaitDagTimer[],
  subtasks: readonly WaitDagSubtask[],
): WaitDagDecision {
  const timerMap = new Map<string, WaitDagTimer>();
  let activeTimerCount = 0;
  for (const t of timers) {
    timerMap.set(t.timerId, t);
    if (t.active) activeTimerCount += 1;
  }
  const subtaskMap = new Map<string, WaitDagSubtask>();
  for (const s of subtasks) subtaskMap.set(s.subtaskId, s);

  let skippedInterrupting = 0;
  const ready: WaitDagSubtask[] = [];
  for (const s of subtasks) {
    if (s.completed) continue;
    const depsDone = s.dependsOn.every((dep) => subtaskMap.get(dep)?.completed === true);
    const timersClear = s.blockedByTimers.every((tid) => {
      const timer = timerMap.get(tid);
      return timer !== undefined && !timer.active;
    });
    if (!depsDone || !timersClear) continue;
    if (s.interruptsForeground) {
      skippedInterrupting += 1;
      continue;
    }
    ready.push(s);
  }
  ready.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    return a.subtaskId < b.subtaskId ? -1 : a.subtaskId > b.subtaskId ? 1 : 0;
  });
  return {
    selectedSubtaskId: ready.length > 0 ? ready[0].subtaskId : null,
    activeTimerCount,
    skippedInterrupting,
    readySubtaskIds: ready.map((s) => s.subtaskId).sort(),
  };
}

export function evaluatePhysicsPreview(input: PhysicsPreviewInput): PhysicsPreviewResult {
  const rho = Number.isFinite(input.utilizationRho) && input.utilizationRho >= 0 ? input.utilizationRho : 0;
  const cs2 = input.cs2 !== undefined && Number.isFinite(input.cs2) && input.cs2 >= 0 ? input.cs2 : DEFAULT_MG1_CS2;
  const meanSvc =
    input.meanServiceMs !== undefined && Number.isFinite(input.meanServiceMs) && input.meanServiceMs >= 0
      ? input.meanServiceMs
      : 0;

  const loadShed429 = rho >= RHO_LOAD_SHED_THRESHOLD;
  const saturated = rho >= 1.0;
  let retryAfterSecs = 0;
  if (loadShed429) {
    retryAfterSecs = saturated
      ? MAX_RETRY_AFTER_SECS
      : Math.min(MAX_RETRY_AFTER_SECS, Math.max(1, Math.ceil(1 + (rho - RHO_LOAD_SHED_THRESHOLD) * 50)));
  }
  const queueWaitFactor = saturated ? null : (rho * (1 + cs2)) / (2 * (1 - rho));
  const queueWaitMs = queueWaitFactor !== null && meanSvc > 0 ? queueWaitFactor * meanSvc : null;

  let hhi = 0;
  if (input.providerShares && input.providerShares.length > 0) {
    const clean = input.providerShares.filter((s) => Number.isFinite(s) && s >= 0);
    const total = clean.reduce((acc, v) => acc + v, 0);
    if (total > 0) {
      hhi = clean.reduce((acc, v) => {
        const share = v / total;
        return acc + share * share;
      }, 0);
    }
  }
  const hhiConcentrated = hhi > DEFAULT_MAX_HHI;

  const totalKvBytes =
    input.kvBuckets.weights + input.kvBuckets.ssm + input.kvBuckets.hotKv + input.kvBuckets.coldSsd;

  let kPoolHomogeneous = true;
  let poolK = 0;
  if (input.loopCountsInBatch.length > 0) {
    poolK = input.loopCountsInBatch[0];
    kPoolHomogeneous = input.loopCountsInBatch.every((k) => k > 0 && k === poolK);
    if (!kPoolHomogeneous) poolK = 0;
  }

  const flm05Paused = input.freeOsRamMiB < MIN_FREE_OS_RAM_MIB;
  const nvmeThrottle = input.nvmeFreeGiB < MIN_NVME_FREE_GIB;
  const netFlowGbPerDay =
    input.flowInGbPerDay !== undefined || input.flowOutGbPerDay !== undefined
      ? (input.flowInGbPerDay ?? 0) - (input.flowOutGbPerDay ?? 0)
      : null;

  const alerts: string[] = [];
  if (loadShed429) alerts.push("mg1_load_shed_429");
  if (flm05Paused) alerts.push("flm05_ram_floor_breach");
  if (nvmeThrottle) alerts.push("nvme_buffer_below_16gib");
  if (!kPoolHomogeneous) alerts.push("dory2_mixed_k_pool_rejected");
  if (hhiConcentrated) alerts.push("hhi_provider_concentration_alert");

  return {
    utilizationRho: rho,
    cs2,
    queueWaitFactor,
    queueWaitMs,
    saturated,
    loadShed429,
    retryAfterSecs,
    hhi,
    hhiConcentrated,
    totalKvBytes,
    flm05Paused,
    nvmeThrottle,
    kPoolHomogeneous,
    poolK,
    netFlowGbPerDay,
    admitted: !loadShed429 && !flm05Paused && !nvmeThrottle && kPoolHomogeneous,
    alerts,
  };
}

export function formatGiBFromBytes(bytes: bigint): string {
  const mib = Number(bytes / 1048576n);
  if (mib >= 1024) return `${(mib / 1024).toFixed(2)} GiB`;
  return `${mib} MiB`;
}

export function initialPreviewTimers(): WaitDagTimer[] {
  return [
    { timerId: "t-ci-build", durationSecs: 300, remainingSecs: 180, wakeOn: ["ci_build_done"], active: true },
    { timerId: "t-mcp-scrape", durationSecs: 900, remainingSecs: 840, wakeOn: ["scrape_ready", "user_abort"], active: true },
  ];
}

export function initialPreviewSubtasks(): WaitDagSubtask[] {
  return [
    {
      subtaskId: "sub-blocked-merge",
      kind: "p2p_map_merge",
      dependsOn: [],
      blockedByTimers: ["t-ci-build"],
      priority: 100,
      interruptsForeground: false,
      completed: false,
    },
    {
      subtaskId: "sub-fg-noisy",
      kind: "dag_route",
      dependsOn: [],
      blockedByTimers: [],
      priority: 99,
      interruptsForeground: true,
      completed: false,
    },
    {
      subtaskId: "sub-ready-docs",
      kind: "dag_route",
      dependsOn: [],
      blockedByTimers: [],
      priority: 50,
      interruptsForeground: false,
      completed: false,
    },
  ];
}
