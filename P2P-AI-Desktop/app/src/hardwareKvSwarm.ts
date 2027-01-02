/**
 * hardwareKvSwarm.ts -- NXH-W9-01 & NXH-W9-02: Pure TypeScript Dual-Lane routing
 * policy (FastSingleChat + SharedPrefixMultiAgentSwarm) and Hardware / KV Advisor
 * matrix (<8 / 8 / 16 / 24 / 48+ GB x 7 workloads).
 *
 * Grounding:
 *   - Dual-Lane routing keeps FastSingleChat for B=1 interactive chat and gates
 *     SharedPrefixMultiAgentSwarm (4..64 lightweight browser/crawl/video/transcript
 *     research agents) behind default_enabled=false, FLM-05 >= 1024 MiB free OS RAM,
 *     homogeneous Dory 2.0 loop-k pools, and (when opting into the llama.blood
 *     companion) patched Blood >= 0.0.30 (15 GHSAs affect <= 0.0.28).
 *   - Advisor matrix reports all 4 honest KV memory buckets via BigInt summation
 *     (weights, ssm, hotKv, coldSsd; HKV/issues/1).
 *   - Hard safety warnings: Gemma 4 Q8_0 drift (~3x), non-QAT Q4_0 (0/10 needles),
 *     Agnes 3.1 Flash (GGUF-only, reject Python plugin CWE-94, higher hallucination
 *     rate 39/44/17 vs Qwen 4 18/16/65), KVBits HARD QUARANTINED (MIT + No-Claude,
 *     arXiv:2612.40502, 95% -> 45% verbatim quote drop), and LastKV opt-in prefill
 *     penalty tuple (1.81, 2.50).
 *
 * Security:
 *   - Pure deterministic helpers: zero DOM, network, polling timers (CCR-5), or secrets.
 *   - Strict numeric/semver bounds (CWE-20, CWE-400) and BigInt byte sums (CWE-190).
 */

export type InferenceLane = "FastSingleChat" | "SharedPrefixMultiAgentSwarm";
export type SwarmResearchRole = "browser" | "crawl" | "video" | "transcript";
export type HardwareTierId = "<8" | "8" | "16" | "24" | "48+";
export type AdvisorWorkloadId =
  | "fast_chat"
  | "browser_crawl_swarm"
  | "coding_dev"
  | "agentic_coding_100k"
  | "exact_quote_rag"
  | "parallel_agent_server"
  | "long_context_1m";
export type KvQuantId = "FP16" | "BF16" | "Q8_0" | "Q4_0";
export type ModelProfileId = "qwen4_default" | "gemma4" | "agnes31_flash" | "dory2_looped";

export const SWARM_DEFAULT_ENABLED = false;
export const MIN_SWARM_AGENTS = 4;
export const MAX_SWARM_AGENTS = 64;
export const MIN_SAFE_BLOOD_VERSION = "0.0.30" as const;
export const FLM05_MIN_FREE_OS_RAM_MIB = 1024;
export const LASTKV_PREFILL_PENALTY_RANGE: readonly [number, number] = [1.81, 2.5];
export const KVBITS_QUARANTINE_ID = "KVBits (arXiv:2612.40502)" as const;

export const SWARM_RESEARCH_ROLES: readonly SwarmResearchRole[] = [
  "browser",
  "crawl",
  "video",
  "transcript",
];

export const SWARM_AGENT_PRESETS: readonly number[] = [4, 8, 16, 32, 64];

export const BLOOD_VERSION_PRESETS = [
  { id: "0.0.28", label: "Blood 0.0.28 (BLOCKED: 15 GHSAs)" },
  { id: "0.0.29", label: "Blood 0.0.29 (BLOCKED: < 0.0.30)" },
  { id: "0.0.30", label: "Blood 0.0.30 (safe minimum)" },
  { id: "0.0.31", label: "Blood 0.0.31 (safe)" },
] as const;

export const HARDWARE_TIERS: readonly { id: HardwareTierId; label: string }[] = [
  { id: "<8", label: "<8 GB RAM / Entry" },
  { id: "8", label: "8 GB VRAM / Unified" },
  { id: "16", label: "16 GB VRAM / Unified" },
  { id: "24", label: "24 GB VRAM (3090/4090)" },
  { id: "48+", label: "48+ GB GPU Server" },
];

export const ADVISOR_WORKLOADS: readonly { id: AdvisorWorkloadId; label: string }[] = [
  { id: "fast_chat", label: "Fast single-chat & drafting" },
  { id: "browser_crawl_swarm", label: "Browser / crawl / video / transcript swarm" },
  { id: "coding_dev", label: "Coding & multi-turn dev" },
  { id: "agentic_coding_100k", label: "Agentic coding (100K+ ctx)" },
  { id: "exact_quote_rag", label: "Exact-quote legal/code RAG" },
  { id: "parallel_agent_server", label: "16-64 parallel shared-prefix agents" },
  { id: "long_context_1m", label: "Extreme 100K-1M context overflow" },
];

export interface KvFourBucketsBytes {
  weights: bigint;
  ssm: bigint;
  hotKv: bigint;
  coldSsd: bigint;
}

export interface DualLaneInput {
  lane: InferenceLane;
  swarmDefaultEnabled: boolean;
  agentCount: number;
  researchRole: SwarmResearchRole;
  useBloodCompanion: boolean;
  bloodVersion: string;
  freeOsRamMiB: number;
  loopCountsInBatch: readonly number[];
}

export interface DualLaneDecision {
  admitted: boolean;
  effectiveLane: InferenceLane;
  bloodGatePassed: boolean;
  flm05Ok: boolean;
  kPoolHomogeneous: boolean;
  sharedPrefixEstimateBytes: bigint;
  unsharedPrefixEstimateBytes: bigint;
  reasonCodes: string[];
  summary: string;
  referenceAnchorNote: string;
}

export interface AdvisorMatrixEntry {
  tier: HardwareTierId;
  workload: AdvisorWorkloadId;
  recommendedLane: InferenceLane;
  recommendedStrategy: string;
  recommendedKvQuant: "FP16" | "BF16" | "Q8_0";
  kvBucketsBytes: KvFourBucketsBytes;
  requiresFreeOsRamMiB: number;
  allowLastKvOptIn: boolean;
  lastKvPrefillPenaltyRange: readonly [number, number];
  allowAgnes31FlashOptIn: boolean;
  kvBitsQuarantined: true;
  warnings: readonly string[];
}

export interface HardwareKvAdviceInput {
  tier: HardwareTierId;
  workload: AdvisorWorkloadId;
  modelProfile: ModelProfileId;
  kvQuant: KvQuantId;
  freeOsRamMiB: number;
  lastKvOptIn: boolean;
  kvBitsRequested: boolean;
  agnesPythonPluginRequested?: boolean;
}

export interface HardwareKvAdviceResult {
  admitted: boolean;
  entry: AdvisorMatrixEntry;
  totalKvBytes: bigint;
  flm05Ok: boolean;
  kvBitsBlocked: boolean;
  nonQatQ4Blocked: boolean;
  agnesPluginBlocked: boolean;
  gemma4Q8DriftWarning: boolean;
  lastKvActive: boolean;
  lastKvPrefillPenaltyRange: readonly [number, number] | null;
  warnings: string[];
  blockReasons: string[];
}

const GIB = 1_073_741_824n;
const MIB = 1_048_576n;

export function sumFourBucketKvBytes(b: KvFourBucketsBytes): bigint {
  return b.weights + b.ssm + b.hotKv + b.coldSsd;
}

export function formatBytesCompact(bytes: bigint): string {
  if (bytes < 0n) return "0 MiB";
  const mib = Number(bytes / MIB);
  if (mib >= 1024) return `${(mib / 1024).toFixed(2)} GiB`;
  return `${mib} MiB`;
}

/**
 * Strict semver parser for Blood toolchain safety gate (rejects pre-release/dirty
 * strings so unsafe <= 0.0.29 builds can never bypass the 0.0.30 GHSA floor).
 */
export function parseStrictSemver(version: string): [number, number, number] | null {
  if (typeof version !== "string") return null;
  const trimmed = version.trim();
  const match = /^(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  return [major, minor, patch];
}

export function isBloodVersionSafe(version: string): boolean {
  const parsed = parseStrictSemver(version);
  if (!parsed) return false;
  const min = parseStrictSemver(MIN_SAFE_BLOOD_VERSION);
  if (!min) return false;
  if (parsed[0] !== min[0]) return parsed[0] > min[0];
  if (parsed[1] !== min[1]) return parsed[1] > min[1];
  return parsed[2] >= min[2];
}

function isKPoolHomogeneous(counts: readonly number[]): boolean {
  if (counts.length === 0) return true;
  const first = counts[0];
  if (!Number.isInteger(first) || first <= 0) return false;
  return counts.every((k) => Number.isInteger(k) && k === first);
}

/**
 * Evaluates Dual-Lane routing policy for FastSingleChat vs SharedPrefixMultiAgentSwarm.
 * SharedPrefixMultiAgentSwarm is default_enabled: false and bounds agents to 4..64.
 */
export function evaluateDualLanePolicy(input: DualLaneInput): DualLaneDecision {
  const reasons: string[] = [];
  const flm05Ok =
    Number.isFinite(input.freeOsRamMiB) && input.freeOsRamMiB >= FLM05_MIN_FREE_OS_RAM_MIB;
  const kPoolOk = isKPoolHomogeneous(input.loopCountsInBatch);
  const bloodOk = !input.useBloodCompanion || isBloodVersionSafe(input.bloodVersion);

  const safeRole = SWARM_RESEARCH_ROLES.includes(input.researchRole);
  const safeAgents =
    Number.isInteger(input.agentCount) &&
    input.agentCount >= MIN_SWARM_AGENTS &&
    input.agentCount <= MAX_SWARM_AGENTS;

  // Deterministic reference KV estimate anchored to modal-H100 16-agent snapshot:
  // ~3.9 GiB shared vs ~9.8 GiB unshared for 16 agents (clearly labelled non-live).
  const refAgentCount = safeAgents ? BigInt(input.agentCount) : 0n;
  const sharedPrefixEstimateBytes =
    input.lane === "SharedPrefixMultiAgentSwarm" && safeAgents
      ? 2_048n * MIB + refAgentCount * 122n * MIB
      : 0n;
  const unsharedPrefixEstimateBytes =
    input.lane === "SharedPrefixMultiAgentSwarm" && safeAgents
      ? refAgentCount * 627n * MIB
      : 0n;

  if (!flm05Ok) reasons.push("flm05_ram_floor_breach");
  if (!kPoolOk) reasons.push("dory2_mixed_k_pool_rejected");

  if (input.lane === "FastSingleChat") {
    return {
      admitted: reasons.length === 0,
      effectiveLane: "FastSingleChat",
      bloodGatePassed: true,
      flm05Ok,
      kPoolHomogeneous: kPoolOk,
      sharedPrefixEstimateBytes: 0n,
      unsharedPrefixEstimateBytes: 0n,
      reasonCodes: reasons,
      summary:
        reasons.length === 0
          ? "FastSingleChat lane admitted for B=1 interactive chat or dense reasoning."
          : `FastSingleChat blocked: ${reasons.join(", ")}.`,
      referenceAnchorNote: "Reference anchor only (not live telemetry): 15.8 ms B=1 TTFT class.",
    };
  }

  if (!input.swarmDefaultEnabled) reasons.push("swarm_disabled_by_default");
  if (!safeAgents) reasons.push("swarm_agent_count_out_of_bounds_4_64");
  if (!safeRole) reasons.push("unsupported_swarm_research_role");
  if (!bloodOk) reasons.push("blood_version_unsafe_below_0_0_30");

  const admitted = reasons.length === 0;
  return {
    admitted,
    effectiveLane: admitted ? "SharedPrefixMultiAgentSwarm" : "FastSingleChat",
    bloodGatePassed: bloodOk,
    flm05Ok,
    kPoolHomogeneous: kPoolOk,
    sharedPrefixEstimateBytes,
    unsharedPrefixEstimateBytes,
    reasonCodes: reasons,
    summary: admitted
      ? `SharedPrefixMultiAgentSwarm admitted: ${input.agentCount} ${input.researchRole} agents (${input.useBloodCompanion ? `llama.blood Blood ${input.bloodVersion}` : "native shared_prefix_gqa.rs"}).`
      : `SharedPrefixMultiAgentSwarm gated (${reasons.join(", ")}); stays on FastSingleChat fallback.`,
    referenceAnchorNote:
      "Reference anchor only (not live telemetry): ~3.9 GiB shared vs ~9.8 GiB unshared at 16 agents (275 ms vs 1,583 ms TTFT; 1.31x engine / 3.92x server ref).",
  };
}

const WARNING_KVBITS =
  "KVBits (arXiv:2612.40502) is HARD QUARANTINED (non-OSI MIT + No-Claude); never clone/bundle; 95% -> 45% verbatim quote drop and 0.4-0.8 GB helper overhead.";
const WARNING_NON_QAT_Q4 =
  "Non-QAT Q4_0 KV dropped to 0/10 needles in Video 38 testing; do not use for exact-quote or long-context recall.";
const WARNING_GEMMA4_Q8 =
  "Gemma 4 Q8_0 KV shows ~3x reported drift; prefer FP16/BF16 or verify architecture drift before enabling.";
const WARNING_AGNES =
  "Agnes 3.1 Flash: GGUF-only (reject custom Python plugin CWE-94) and higher factual hallucination rate (39/44/17 vs Qwen 4 18/16/65).";
const WARNING_LASTKV =
  "LastKV opt-in adds 1.81x TTFT (H100 B=1 128K) up to 2.50x prefill slowdown; suite_d_kl drift flagged on 1/15 agent_vision.";
const WARNING_DORY_KPOOL =
  "Never mix Dory 2.0 loop-k pools (e.g. k=1 and k=4) in one batch (173 -> 67 tok/s cliff).";

function buildTierBuckets(tier: HardwareTierId, workload: AdvisorWorkloadId): KvFourBucketsBytes {
  const baseWeights: Record<HardwareTierId, bigint> = {
    "<8": 2_048n * MIB,
    "8": 2_560n * MIB,
    "16": 8_192n * MIB,
    "24": 14_336n * MIB,
    "48+": 24_576n * MIB,
  };
  const hotByWorkload: Record<AdvisorWorkloadId, bigint> = {
    fast_chat: 512n * MIB,
    browser_crawl_swarm: 1_536n * MIB,
    coding_dev: 2_048n * MIB,
    agentic_coding_100k: 2_048n * MIB,
    exact_quote_rag: 3_072n * MIB,
    parallel_agent_server: 3_994n * MIB,
    long_context_1m: 2_048n * MIB,
  };
  const ssmByTier: Record<HardwareTierId, bigint> = {
    "<8": 32n * MIB,
    "8": 64n * MIB,
    "16": 128n * MIB,
    "24": 256n * MIB,
    "48+": 512n * MIB,
  };
  const coldSsd =
    workload === "long_context_1m"
      ? 4n * GIB
      : workload === "browser_crawl_swarm" || workload === "parallel_agent_server"
        ? 1n * GIB
        : 0n;
  return {
    weights: baseWeights[tier],
    ssm: ssmByTier[tier],
    hotKv: hotByWorkload[workload],
    coldSsd,
  };
}

function makeMatrixEntry(
  tier: HardwareTierId,
  workload: AdvisorWorkloadId,
): AdvisorMatrixEntry {
  const isSwarm = workload === "browser_crawl_swarm" || workload === "parallel_agent_server";
  const isExact = workload === "exact_quote_rag";
  const isLong1m = workload === "long_context_1m";

  let recommendedStrategy: string;
  let recommendedKvQuant: "FP16" | "BF16" | "Q8_0" = "Q8_0";
  let allowLastKvOptIn = false;
  let allowAgnes31FlashOptIn = false;
  const warnings: string[] = [WARNING_KVBITS];

  if (tier === "<8") {
    recommendedStrategy = isSwarm
      ? "4x lightweight <=2B-3B Q4_K_M shared-prefix fan-out (sequential fallback if RAM tight; load->run->unload CCR-5)"
      : "1.5B-3B Q4_K_M (load->run->unload CCR-5); avoid >= 0.4 GB KV helper overhead";
    recommendedKvQuant = isExact ? "FP16" : "Q8_0";
    warnings.push("Keep FLM-05 >= 1 GiB free OS RAM; do not add 0.4-0.8 GB KV helper overhead below ~3,100 tokens.");
  } else if (tier === "8") {
    recommendedStrategy = isSwarm
      ? "4-8x lightweight 3B Q4_K_M shared-prefix swarm + optional synthesis pass (CCR-5 unload idle)"
      : "<= 4B Q4_K_M or small Dory 2.0 looped model (<= 16K-32K ctx, load->run->unload)";
    recommendedKvQuant = isExact ? "FP16" : "Q8_0";
    warnings.push(WARNING_NON_QAT_Q4);
    if (isSwarm) warnings.push(WARNING_DORY_KPOOL);
  } else if (tier === "16") {
    recommendedStrategy = isSwarm
      ? "8-16x 3B-8B Q4_K_M shared-prefix swarm (browser/crawl/video/transcript) + Qwen 4 synthesis"
      : isExact
        ? "Qwen 4 calibrated abstention (FP16/BF16 KV, zero lossy compression)"
        : "Qwen 4 35B-A3B (~2 GB KV @ 100K) or Agnes 3.1 Flash GGUF w/ --n-cpu-moe 30 + lookup in CPU RAM";
    recommendedKvQuant = isExact ? "FP16" : "Q8_0";
    allowAgnes31FlashOptIn = !isExact && (workload === "coding_dev" || workload === "agentic_coding_100k");
    allowLastKvOptIn = isLong1m;
    warnings.push(WARNING_NON_QAT_Q4);
    warnings.push(WARNING_GEMMA4_Q8);
    if (allowAgnes31FlashOptIn) warnings.push(WARNING_AGNES);
    if (isSwarm) warnings.push(WARNING_DORY_KPOOL);
    if (allowLastKvOptIn) warnings.push(WARNING_LASTKV);
  } else if (tier === "24") {
    recommendedStrategy = isSwarm
      ? "8-32x 3B-8B Q4_K_M shared-prefix swarm (browser/crawl/video/transcript) + Qwen 4 synthesis"
      : isExact
        ? "Qwen 4 35B-A3B (FP16/BF16 KV, calibrated abstention)"
        : workload === "agentic_coding_100k" || workload === "coding_dev"
          ? "Qwen 4 35B-A3B (factual QA) or Agnes 3.1 Flash GGUF w/ --n-cpu-moe 10 (coding), or Glimmer 1.5 (1.4 GB KV @ 100K)"
          : "Qwen 4 35B-A3B / Glimmer 1.5 sparse-KV model";
    recommendedKvQuant = isExact ? "BF16" : "Q8_0";
    allowAgnes31FlashOptIn = !isExact && (workload === "coding_dev" || workload === "agentic_coding_100k");
    allowLastKvOptIn = isLong1m || workload === "agentic_coding_100k";
    warnings.push(WARNING_GEMMA4_Q8);
    warnings.push(WARNING_NON_QAT_Q4);
    if (allowAgnes31FlashOptIn) warnings.push(WARNING_AGNES);
    if (allowLastKvOptIn) warnings.push(WARNING_LASTKV);
    if (isSwarm) warnings.push(WARNING_DORY_KPOOL);
  } else {
    recommendedStrategy = isSwarm
      ? "16-64x shared-prefix GQA batching + homogeneous Dory 2.0 k-pools; StrideKV s=2 (+34%-66% vs ShadowKV)"
      : isExact
        ? "Qwen 4 class (BF16/FP16 KV, calibrated abstention, zero lossy KV compression)"
        : "FastSingleChat (llama.cpp) for B=1 / Qwen3-32B; StrideKV s=2 for batched long-ctx";
    recommendedKvQuant = isExact ? "BF16" : "Q8_0";
    allowAgnes31FlashOptIn = !isExact && (workload === "coding_dev" || workload === "agentic_coding_100k");
    allowLastKvOptIn = isLong1m;
    warnings.push(WARNING_DORY_KPOOL);
    warnings.push(WARNING_GEMMA4_Q8);
    if (allowAgnes31FlashOptIn) warnings.push(WARNING_AGNES);
    if (allowLastKvOptIn) warnings.push(WARNING_LASTKV);
  }

  return {
    tier,
    workload,
    recommendedLane: isSwarm ? "SharedPrefixMultiAgentSwarm" : "FastSingleChat",
    recommendedStrategy,
    recommendedKvQuant,
    kvBucketsBytes: buildTierBuckets(tier, workload),
    requiresFreeOsRamMiB: FLM05_MIN_FREE_OS_RAM_MIB,
    allowLastKvOptIn,
    lastKvPrefillPenaltyRange: LASTKV_PREFILL_PENALTY_RANGE,
    allowAgnes31FlashOptIn,
    kvBitsQuarantined: true,
    warnings,
  };
}

/** Complete 5 x 7 = 35 Hardware / KV Advisor matrix (<8/8/16/24/48+ GB x 7 workloads). */
export const HARDWARE_KV_ADVISOR_MATRIX: readonly AdvisorMatrixEntry[] = HARDWARE_TIERS.flatMap((t) =>
  ADVISOR_WORKLOADS.map((w) => makeMatrixEntry(t.id, w.id)),
);

export function getAdvisorMatrixEntry(
  tier: HardwareTierId,
  workload: AdvisorWorkloadId,
): AdvisorMatrixEntry {
  const found = HARDWARE_KV_ADVISOR_MATRIX.find((e) => e.tier === tier && e.workload === workload);
  return found ?? HARDWARE_KV_ADVISOR_MATRIX[0];
}

/** Evaluates one Hardware / KV Advisor choice against FLM-05, quarantine, drift, and penalty rules. */
export function adviseHardwareKv(input: HardwareKvAdviceInput): HardwareKvAdviceResult {
  const entry = getAdvisorMatrixEntry(input.tier, input.workload);
  const totalKvBytes = sumFourBucketKvBytes(entry.kvBucketsBytes);
  const flm05Ok =
    Number.isFinite(input.freeOsRamMiB) && input.freeOsRamMiB >= FLM05_MIN_FREE_OS_RAM_MIB;

  const kvBitsBlocked = input.kvBitsRequested;
  const nonQatQ4Blocked = input.kvQuant === "Q4_0" && input.workload === "exact_quote_rag";
  const agnesPluginBlocked =
    input.modelProfile === "agnes31_flash" && Boolean(input.agnesPythonPluginRequested);
  const gemma4Q8DriftWarning = input.modelProfile === "gemma4" && input.kvQuant === "Q8_0";
  const lastKvActive = input.lastKvOptIn && entry.allowLastKvOptIn;

  const warnings: string[] = [...entry.warnings];
  const blockReasons: string[] = [];

  if (!flm05Ok) {
    blockReasons.push("flm05_ram_floor_below_1024_mib");
  }
  if (kvBitsBlocked) {
    blockReasons.push("kvbits_hard_quarantined_non_osi");
    if (!warnings.includes(WARNING_KVBITS)) warnings.push(WARNING_KVBITS);
  }
  if (nonQatQ4Blocked) {
    blockReasons.push("non_qat_q4_0_forbidden_for_exact_quote_rag");
    if (!warnings.includes(WARNING_NON_QAT_Q4)) warnings.push(WARNING_NON_QAT_Q4);
  } else if (input.kvQuant === "Q4_0" && !warnings.includes(WARNING_NON_QAT_Q4)) {
    warnings.push(WARNING_NON_QAT_Q4);
  }
  if (agnesPluginBlocked) {
    blockReasons.push("agnes_custom_python_plugin_forbidden_cwe94");
  }
  if (input.modelProfile === "agnes31_flash" && !warnings.includes(WARNING_AGNES)) {
    warnings.push(WARNING_AGNES);
  }
  if (gemma4Q8DriftWarning && !warnings.includes(WARNING_GEMMA4_Q8)) {
    warnings.push(WARNING_GEMMA4_Q8);
  }
  if (input.modelProfile === "dory2_looped" && !warnings.includes(WARNING_DORY_KPOOL)) {
    warnings.push(WARNING_DORY_KPOOL);
  }
  if (lastKvActive && !warnings.includes(WARNING_LASTKV)) {
    warnings.push(WARNING_LASTKV);
  } else if (input.lastKvOptIn && !entry.allowLastKvOptIn) {
    blockReasons.push("lastkv_not_recommended_for_tier_workload");
  }

  return {
    admitted: blockReasons.length === 0,
    entry,
    totalKvBytes,
    flm05Ok,
    kvBitsBlocked,
    nonQatQ4Blocked,
    agnesPluginBlocked,
    gemma4Q8DriftWarning,
    lastKvActive,
    lastKvPrefillPenaltyRange: lastKvActive ? LASTKV_PREFILL_PENALTY_RANGE : null,
    warnings,
    blockReasons,
  };
}
