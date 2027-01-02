/**
 * preDownloadPhysics.ts -- Pure TypeScript Pre-Download Physics estimator (NXH-W12-03).
 *
 * Evaluates honest 4-bucket memory footprint (weights, SSM/linear state, active hot decode KV,
 * cold SSD bytes), NVMe 16 GiB free-disk floor, FLM-05 1024 MiB OS RAM floor, and optional
 * download ETA before pulling a model artifact.
 *
 * Security & honesty:
 *   - Pure deterministic helper with zero DOM, filesystem, or network dependencies.
 *   - Uses BigInt for 4-bucket byte accounting so large model footprints cannot lose precision
 *     or overflow Number.MAX_SAFE_INTEGER (CWE-190).
 *   - Never fabricates download speed: ETA is returned only when measuredBandwidthMbps > 0.
 *   - Fails closed on invalid/non-finite/negative measurements (CWE-20).
 */
import {
  MIN_FREE_OS_RAM_MIB,
  MIN_NVME_FREE_GIB,
} from "./components/WaitDagPhysicsModel.ts";

const BYTES_PER_GIB = 1024n * 1024n * 1024n;

export type PlacementHint = "gpu_resident" | "ram_or_hybrid_offload" | "disk_insufficient" | "invalid";
export type BandwidthStatus = "measured" | "unmeasured";

export interface PreDownloadBucketsBytes {
  weights: bigint;
  ssmState: bigint;
  hotKv: bigint;
  coldSsd: bigint;
}

export interface PreDownloadPhysicsInput {
  downloadBytes: bigint;
  buckets: PreDownloadBucketsBytes;
  freeDiskGiB: number;
  freeOsRamMiB: number;
  activeRuntimeRamMiB: number;
  gpuVramBytes?: bigint;
  measuredBandwidthMbps?: number;
}

export interface PreDownloadPhysicsResult {
  admitted: boolean;
  totalFootprintBytes: bigint;
  totalFootprintBytesString: string;
  downloadGiB: number;
  freeDiskAfterGiB: number;
  freeOsRamAfterMiB: number;
  nvmeFloorOk: boolean;
  flm05RamFloorOk: boolean;
  placementHint: PlacementHint;
  bandwidthStatus: BandwidthStatus;
  estimatedDownloadSecs: number | null;
  alerts: string[];
}

function isFiniteNonNeg(v: number): boolean {
  return typeof v === "number" && Number.isFinite(v) && v >= 0;
}

/**
 * Evaluates whether a model download fits safely inside disk, RAM, and optional VRAM budgets
 * while preserving the 16 GiB NVMe floor and FLM-05 1 GiB free OS RAM floor.
 */
export function evaluatePreDownloadPhysics(
  input: PreDownloadPhysicsInput,
): PreDownloadPhysicsResult {
  const alerts: string[] = [];
  const { weights, ssmState, hotKv, coldSsd } = input.buckets;
  const gpuVram = input.gpuVramBytes ?? 0n;

  if (
    input.downloadBytes < 0n ||
    weights < 0n ||
    ssmState < 0n ||
    hotKv < 0n ||
    coldSsd < 0n ||
    gpuVram < 0n ||
    !isFiniteNonNeg(input.freeDiskGiB) ||
    !isFiniteNonNeg(input.freeOsRamMiB) ||
    !isFiniteNonNeg(input.activeRuntimeRamMiB)
  ) {
    return {
      admitted: false,
      totalFootprintBytes: 0n,
      totalFootprintBytesString: "0",
      downloadGiB: 0,
      freeDiskAfterGiB: 0,
      freeOsRamAfterMiB: 0,
      nvmeFloorOk: false,
      flm05RamFloorOk: false,
      placementHint: "invalid",
      bandwidthStatus: "unmeasured",
      estimatedDownloadSecs: null,
      alerts: ["invalid_input"],
    };
  }

  const totalFootprintBytes = weights + ssmState + hotKv + coldSsd;
  const activeBytes = weights + ssmState + hotKv;
  const downloadGiB = Number(((input.downloadBytes * 1000n) / BYTES_PER_GIB)) / 1000;
  const freeDiskAfterGiB = input.freeDiskGiB - downloadGiB;
  const freeOsRamAfterMiB = input.freeOsRamMiB - input.activeRuntimeRamMiB;

  const nvmeFloorOk = freeDiskAfterGiB >= MIN_NVME_FREE_GIB;
  const flm05RamFloorOk = freeOsRamAfterMiB >= MIN_FREE_OS_RAM_MIB;

  if (!nvmeFloorOk) alerts.push("nvme_floor_16gib_breach");
  if (!flm05RamFloorOk) alerts.push("flm05_ram_floor_1024mib_breach");

  let placementHint: PlacementHint;
  if (!nvmeFloorOk) {
    placementHint = "disk_insufficient";
  } else if (gpuVram > 0n && activeBytes <= gpuVram) {
    placementHint = "gpu_resident";
  } else {
    placementHint = "ram_or_hybrid_offload";
    if (gpuVram > 0n) {
      alerts.push("vram_offload_required");
    }
  }

  let bandwidthStatus: BandwidthStatus = "unmeasured";
  let estimatedDownloadSecs: number | null = null;
  if (
    input.measuredBandwidthMbps !== undefined &&
    Number.isFinite(input.measuredBandwidthMbps) &&
    input.measuredBandwidthMbps > 0
  ) {
    bandwidthStatus = "measured";
    if (input.downloadBytes === 0n) {
      estimatedDownloadSecs = 0;
    } else {
      const bits = Number(input.downloadBytes * 8n);
      const bitsPerSec = input.measuredBandwidthMbps * 1_000_000;
      estimatedDownloadSecs = Math.ceil(bits / bitsPerSec);
    }
  } else {
    alerts.push("bandwidth_unmeasured");
  }

  return {
    admitted: nvmeFloorOk && flm05RamFloorOk,
    totalFootprintBytes,
    totalFootprintBytesString: totalFootprintBytes.toString(),
    downloadGiB,
    freeDiskAfterGiB,
    freeOsRamAfterMiB,
    nvmeFloorOk,
    flm05RamFloorOk,
    placementHint,
    bandwidthStatus,
    estimatedDownloadSecs,
    alerts,
  };
}
