/**
 * components/PreDownloadPhysicsCard.tsx -- Picker-first pre-download physics check (NXH-W12-03).
 *
 * Calls `evaluatePreDownloadPhysics` (src/preDownloadPhysics.ts) inside the Models page so users
 * see the honest 4-bucket BigInt memory footprint (weights, SSM/linear state, active hot decode KV,
 * cold SSD bytes), 16 GiB NVMe write-buffer floor, FLM-05 1024 MiB OS RAM floor, placement hint,
 * and measured/unmeasured download ETA before pulling a model.
 *
 * Security & honesty:
 *   - Pure client-side calculation; zero network calls, zero timers/polling (CCR-5).
 *   - Picker-first controls (CCR-3) with numeric clamps and React text-only rendering (CWE-79).
 *   - Zero inline styles (CSP style-src 'self'), zero <img>, zero <i> elements.
 *   - Never fabricates download speed: ETA appears only when measured bandwidth > 0 Mbps.
 */
import { useMemo, useState } from "react";
import {
  evaluatePreDownloadPhysics,
  type PreDownloadPhysicsInput,
} from "../preDownloadPhysics.ts";
import { Badge, Field, Panel, Select, TextInput } from "./ui/index.tsx";

const GIB = 1024n * 1024n * 1024n;
const MIB = 1024n * 1024n;

export interface ModelPhysicsPreset {
  id: string;
  label: string;
  downloadBytes: bigint;
  weightsBytes: bigint;
  ssmStateBytes: bigint;
  hotKvBytes: bigint;
  coldSsdBytes: bigint;
}

export const MODEL_PHYSICS_PRESETS: readonly ModelPhysicsPreset[] = [
  {
    id: "3b_q4",
    label: "3B Q4 (~2 GiB)",
    downloadBytes: 2n * GIB,
    weightsBytes: 2n * GIB,
    ssmStateBytes: 0n,
    hotKvBytes: 512n * MIB,
    coldSsdBytes: 0n,
  },
  {
    id: "8b_q4",
    label: "8B Q4 (~5 GiB)",
    downloadBytes: 5n * GIB,
    weightsBytes: 5n * GIB,
    ssmStateBytes: 0n,
    hotKvBytes: 1n * GIB,
    coldSsdBytes: 0n,
  },
  {
    id: "32b_q4",
    label: "32B Q4 (~20 GiB)",
    downloadBytes: 20n * GIB,
    weightsBytes: 20n * GIB,
    ssmStateBytes: 0n,
    hotKvBytes: 2n * GIB,
    coldSsdBytes: 0n,
  },
  {
    id: "70b_q4",
    label: "70B Q4 (~42 GiB)",
    downloadBytes: 42n * GIB,
    weightsBytes: 42n * GIB,
    ssmStateBytes: 0n,
    hotKvBytes: 4n * GIB,
    coldSsdBytes: 0n,
  },
  {
    id: "node_disk",
    label: "Current node disk total",
    downloadBytes: 0n,
    weightsBytes: 0n,
    ssmStateBytes: 0n,
    hotKvBytes: 0n,
    coldSsdBytes: 0n,
  },
];

function parseNonNegNumber(raw: string, fallback: number): number {
  const n = Number(raw.trim());
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function formatGiB(bytes: bigint): string {
  const whole = bytes / GIB;
  const tenths = ((bytes % GIB) * 10n) / GIB;
  return `${whole.toString()}.${tenths.toString()} GiB`;
}

export function buildPreDownloadPhysicsInput(params: {
  presetId: string;
  servedDiskBytes: bigint;
  freeDiskGiB: number;
  freeOsRamMiB: number;
  activeRuntimeRamMiB: number;
  gpuVramGiB: number;
  measuredBandwidthMbps?: number;
}): PreDownloadPhysicsInput {
  const preset =
    MODEL_PHYSICS_PRESETS.find((p) => p.id === params.presetId) ?? MODEL_PHYSICS_PRESETS[1];
  const isNodeDisk = preset.id === "node_disk";
  const diskBytes = params.servedDiskBytes >= 0n ? params.servedDiskBytes : 0n;
  return {
    downloadBytes: isNodeDisk ? diskBytes : preset.downloadBytes,
    buckets: {
      weights: isNodeDisk ? diskBytes : preset.weightsBytes,
      ssmState: preset.ssmStateBytes,
      hotKv: preset.hotKvBytes,
      coldSsd: preset.coldSsdBytes,
    },
    freeDiskGiB: params.freeDiskGiB,
    freeOsRamMiB: params.freeOsRamMiB,
    activeRuntimeRamMiB: params.activeRuntimeRamMiB,
    gpuVramBytes:
      Number.isFinite(params.gpuVramGiB) && params.gpuVramGiB > 0
        ? BigInt(Math.round(params.gpuVramGiB * 1024)) * MIB
        : 0n,
    measuredBandwidthMbps: params.measuredBandwidthMbps,
  };
}

export interface PreDownloadPhysicsCardProps {
  servedDiskBytes?: number;
}

export function PreDownloadPhysicsCard({ servedDiskBytes = 0 }: PreDownloadPhysicsCardProps) {
  const [presetId, setPresetId] = useState("8b_q4");
  const [freeDiskStr, setFreeDiskStr] = useState("80");
  const [freeRamStr, setFreeRamStr] = useState("8192");
  const [runtimeRamStr, setRuntimeRamStr] = useState("2048");
  const [vramStr, setVramStr] = useState("12");
  const [bandwidthStr, setBandwidthStr] = useState("");

  const diskBig = useMemo(
    () => (Number.isFinite(servedDiskBytes) && servedDiskBytes > 0 ? BigInt(Math.trunc(servedDiskBytes)) : 0n),
    [servedDiskBytes],
  );

  const input = useMemo(() => {
    const bwTrim = bandwidthStr.trim();
    const bwVal = bwTrim.length > 0 ? Number(bwTrim) : undefined;
    return buildPreDownloadPhysicsInput({
      presetId,
      servedDiskBytes: diskBig,
      freeDiskGiB: parseNonNegNumber(freeDiskStr, Number.NaN),
      freeOsRamMiB: parseNonNegNumber(freeRamStr, Number.NaN),
      activeRuntimeRamMiB: parseNonNegNumber(runtimeRamStr, Number.NaN),
      gpuVramGiB: parseNonNegNumber(vramStr, 0),
      measuredBandwidthMbps: bwVal,
    });
  }, [presetId, diskBig, freeDiskStr, freeRamStr, runtimeRamStr, vramStr, bandwidthStr]);

  const result = useMemo(() => evaluatePreDownloadPhysics(input), [input]);

  const etaLabel =
    result.bandwidthStatus === "measured" && result.estimatedDownloadSecs !== null
      ? `${result.estimatedDownloadSecs}s (measured)`
      : "Unmeasured (enter measured Mbps)";

  return (
    <Panel
      title="Pre-download physics check"
      note="Checks 4-bucket BigInt memory footprint (weights, SSM, hot KV, cold SSD), 16 GiB NVMe floor, and FLM-05 1024 MiB free OS RAM floor before downloading a model. Leave bandwidth blank if unmeasured."
      actions={
        <Badge round tone={result.admitted ? "ok" : "err"}>
          {result.admitted ? "Admitted" : "Blocked"}
        </Badge>
      }
    >
      <div className="grid gap-3 md:grid-cols-3">
        <Field label="Model preset">
          <Select value={presetId} onChange={(e) => setPresetId(e.target.value)}>
            {MODEL_PHYSICS_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.id === "node_disk" ? `${p.label} (${formatGiB(diskBig)})` : p.label}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Free disk (GiB)">
          <TextInput value={freeDiskStr} onChange={(e) => setFreeDiskStr(e.target.value)} />
        </Field>
        <Field label="Free OS RAM (MiB)">
          <TextInput value={freeRamStr} onChange={(e) => setFreeRamStr(e.target.value)} />
        </Field>
        <Field label="Active runtime RAM (MiB)">
          <TextInput value={runtimeRamStr} onChange={(e) => setRuntimeRamStr(e.target.value)} />
        </Field>
        <Field label="GPU VRAM (GiB, 0 = CPU)">
          <TextInput value={vramStr} onChange={(e) => setVramStr(e.target.value)} />
        </Field>
        <Field label="Measured bandwidth (Mbps, optional)">
          <TextInput
            value={bandwidthStr}
            placeholder="unmeasured"
            onChange={(e) => setBandwidthStr(e.target.value)}
          />
        </Field>
      </div>

      <div className="mt-3 grid gap-3 md:grid-cols-4 text-[13px]">
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">4-bucket total</div>
          <div className="font-mono text-xs font-bold">{result.totalFootprintBytesString} B</div>
          <div className="text-xs text-muted">{formatGiB(result.totalFootprintBytes)}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Placement</div>
          <div className="font-medium">{result.placementHint}</div>
          <div className="text-xs text-muted">{`Disk after: ${result.freeDiskAfterGiB.toFixed(2)} GiB`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Floors</div>
          <div className="text-xs">{`NVMe 16 GiB: ${result.nvmeFloorOk ? "ok" : "breach"}`}</div>
          <div className="text-xs">{`FLM-05 1024 MiB: ${result.flm05RamFloorOk ? "ok" : "breach"}`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Download ETA</div>
          <div className="font-medium">{etaLabel}</div>
          <div className="text-xs text-muted">{`RAM after: ${result.freeOsRamAfterMiB.toFixed(0)} MiB`}</div>
        </div>
      </div>

      {result.alerts.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1.5" aria-label="Physics alerts">
          {result.alerts.map((a) => (
            <Badge key={a} round tone="warn">
              {a}
            </Badge>
          ))}
        </div>
      )}
    </Panel>
  );
}
