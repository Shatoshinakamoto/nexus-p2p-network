/**
 * providerCapacity.ts -- A10.3: Pure client-side builder and validator for nexus-provider-capacity/v1
 * desktop quota profiles (mirrors the private master repository and internal/gateway/provider_capacity.go).
 *
 * Security:
 * - Always keeps low_priority_background = true (CCR-1 / CCR-5).
 * - Public HTTPS/WSS URL validation refuses private/loopback/link-local/metadata hosts, userinfo, query & fragment.
 * - Quote-only nexus-credit pricing metadata (default free / omitted); zero wallets, seeds, or transfers.
 * - Pure deterministic fallback preview: direct -> rendezvous -> relay -> unavailable.
 */

export const PROVIDER_CAPACITY_SCHEMA = "nexus-provider-capacity/v1" as const;
export const PROVIDER_CREDIT_ASSET = "nexus-credit" as const;

export type CapacityPresetId = "idle" | "balanced" | "sandbox-worker" | "custom";

export interface CapacityDraft {
  preset: CapacityPresetId;
  providerId: string;
  storageGiB: number;
  workspaceGiB: number;
  cpuCores: number;
  gpuCount: number;
  gpuVramGiB: number;
  egressMbps: number;
  maxJobs: number;
  maxSandboxes: number;
  ttlMinutes: number;
  paidQuotesEnabled: boolean;
  computeMicroPerMin: number;
  storageMicroPerGiBDay: number;
  egressMicroPerGiB: number;
  directUrl: string;
  rendezvousUrl: string;
  relayUrl: string;
}

export interface ProviderCapacityOfferV1 {
  schema: typeof PROVIDER_CAPACITY_SCHEMA;
  provider_id: string;
  issued_at: number;
  expires_at: number;
  storage_bytes: number;
  workspace_bytes: number;
  cpu_millis: number;
  gpu_count: number;
  gpu_vram_bytes: number;
  network_egress_mbps: number;
  max_concurrent_jobs: number;
  max_sandboxes: number;
  low_priority_background: true;
  pricing?: {
    asset: typeof PROVIDER_CREDIT_ASSET;
    compute_micro_per_minute: number;
    storage_micro_per_gib_day: number;
    egress_micro_per_gib: number;
    quote_ttl_seconds: number;
  };
  reachability: {
    direct_urls: string[];
    rendezvous_urls: string[];
    relay_urls: string[];
  };
}

export type ReachDecision =
  | { path: "direct" | "rendezvous" | "relay"; endpoint: string }
  | { path: "unavailable"; endpoint: "" };

const GIB = 1024 * 1024 * 1024;
const PROVIDER_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

export const CAPACITY_PRESETS: Record<Exclude<CapacityPresetId, "custom">, { label: string; summary: string; draft: Partial<CapacityDraft> }> = {
  idle: {
    label: "Idle background (safe default)",
    summary: "1 CPU core, 10 GiB shared (2 GiB workspace), 0 GPUs, 1 job, 0 sandboxes.",
    draft: { storageGiB: 10, workspaceGiB: 2, cpuCores: 1, gpuCount: 0, gpuVramGiB: 0, egressMbps: 25, maxJobs: 1, maxSandboxes: 0 },
  },
  balanced: {
    label: "Balanced share",
    summary: "2 CPU cores, 50 GiB shared (10 GiB workspace), up to 2 jobs and 1 sandbox.",
    draft: { storageGiB: 50, workspaceGiB: 10, cpuCores: 2, gpuCount: 0, gpuVramGiB: 0, egressMbps: 100, maxJobs: 2, maxSandboxes: 1 },
  },
  "sandbox-worker": {
    label: "Sandbox & GPU worker",
    summary: "4 CPU cores, 120 GiB shared (40 GiB workspace), 1 GPU (12 GiB), 4 jobs, 2 sandboxes.",
    draft: { storageGiB: 120, workspaceGiB: 40, cpuCores: 4, gpuCount: 1, gpuVramGiB: 12, egressMbps: 250, maxJobs: 4, maxSandboxes: 2 },
  },
};

export function defaultCapacityDraft(): CapacityDraft {
  return {
    preset: "idle",
    providerId: "local-provider-01",
    storageGiB: 10,
    workspaceGiB: 2,
    cpuCores: 1,
    gpuCount: 0,
    gpuVramGiB: 0,
    egressMbps: 25,
    maxJobs: 1,
    maxSandboxes: 0,
    ttlMinutes: 60,
    paidQuotesEnabled: false,
    computeMicroPerMin: 0,
    storageMicroPerGiBDay: 0,
    egressMicroPerGiB: 0,
    directUrl: "",
    rendezvousUrl: "",
    relayUrl: "",
  };
}

export function applyCapacityPreset(draft: CapacityDraft, preset: CapacityPresetId): CapacityDraft {
  if (preset === "custom") return { ...draft, preset };
  return { ...draft, ...CAPACITY_PRESETS[preset].draft, preset };
}

function isPrivateIPv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^\d+$/.test(p))) return false;
  const o = parts.map(Number);
  if (o.some((n) => n < 0 || n > 255)) return false;
  return o[0] === 0 || o[0] === 10 || o[0] === 127 || (o[0] === 169 && o[1] === 254) || (o[0] === 192 && o[1] === 168) || (o[0] === 172 && o[1] >= 16 && o[1] <= 31);
}

export function isPublicEndpointUrl(raw: string, allowWss: boolean): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return false;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  const okScheme = parsed.protocol === "https:" || (allowWss && parsed.protocol === "wss:");
  if (!okScheme || parsed.username || parsed.password || parsed.search || parsed.hash) return false;
  const host = parsed.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host === "metadata.google.internal") return false;
  if (isPrivateIPv4(host)) return false;
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (bare === "::1" || bare.startsWith("fe80:") || bare.startsWith("fc") || bare.startsWith("fd")) return false;
  return true;
}

export function chooseReachPath(r: ProviderCapacityOfferV1["reachability"]): ReachDecision {
  if (r.direct_urls.length > 0) return { path: "direct", endpoint: r.direct_urls[0] };
  if (r.rendezvous_urls.length > 0) return { path: "rendezvous", endpoint: r.rendezvous_urls[0] };
  if (r.relay_urls.length > 0) return { path: "relay", endpoint: r.relay_urls[0] };
  return { path: "unavailable", endpoint: "" };
}

export function buildCapacityOffer(
  draft: CapacityDraft,
  nowUnix: number = Math.floor(Date.now() / 1000),
): { ok: true; offer: ProviderCapacityOfferV1; reach: ReachDecision } | { ok: false; error: string } {
  const id = draft.providerId.trim();
  if (!PROVIDER_ID_RE.test(id)) return { ok: false, error: "Provider ID must be 1–128 characters of letters, digits, ., _, or -." };
  if (!Number.isFinite(draft.storageGiB) || draft.storageGiB < 0 || draft.workspaceGiB < 0 || draft.workspaceGiB > draft.storageGiB) {
    return { ok: false, error: "Workspace quota must be between 0 and total shared storage." };
  }
  if (!Number.isInteger(draft.cpuCores) || draft.cpuCores < 1 || draft.cpuCores > 1024) {
    return { ok: false, error: "CPU cores must be a whole number from 1 to 1024." };
  }
  if (!Number.isInteger(draft.gpuCount) || draft.gpuCount < 0 || draft.gpuCount > 128) {
    return { ok: false, error: "GPU count must be a whole number from 0 to 128." };
  }
  if (!Number.isInteger(draft.maxJobs) || draft.maxJobs < 1 || draft.maxJobs > 1024) {
    return { ok: false, error: "Max concurrent jobs must be from 1 to 1024." };
  }
  if (!Number.isInteger(draft.maxSandboxes) || draft.maxSandboxes < 0 || draft.maxSandboxes > 1024) {
    return { ok: false, error: "Max sandboxes must be from 0 to 1024." };
  }
  const ttlSec = Math.round(draft.ttlMinutes * 60);
  if (!Number.isInteger(ttlSec) || ttlSec < 60 || ttlSec > 86_400) {
    return { ok: false, error: "Offer lifetime must be between 1 and 1440 minutes." };
  }

  const direct = draft.directUrl.trim() ? [draft.directUrl.trim()] : [];
  const rendezvous = draft.rendezvousUrl.trim() ? [draft.rendezvousUrl.trim()] : [];
  const relay = draft.relayUrl.trim() ? [draft.relayUrl.trim()] : [];
  if (direct.some((u) => !isPublicEndpointUrl(u, true))) return { ok: false, error: "Direct URL must be a public https:// or wss:// address." };
  if (rendezvous.some((u) => !isPublicEndpointUrl(u, false))) return { ok: false, error: "Rendezvous URL must be a public https:// address." };
  if (relay.some((u) => !isPublicEndpointUrl(u, true))) return { ok: false, error: "Relay URL must be a public https:// or wss:// address." };
  if (direct.length === 0 && rendezvous.length === 0 && relay.length === 0) {
    return { ok: false, error: "Enter at least one public relay, rendezvous, or direct URL (no port forwarding required with relay)." };
  }

  const reachability = { direct_urls: direct, rendezvous_urls: rendezvous, relay_urls: relay };
  const offer: ProviderCapacityOfferV1 = {
    schema: PROVIDER_CAPACITY_SCHEMA,
    provider_id: id,
    issued_at: nowUnix,
    expires_at: nowUnix + ttlSec,
    storage_bytes: Math.round(draft.storageGiB * GIB),
    workspace_bytes: Math.round(draft.workspaceGiB * GIB),
    cpu_millis: draft.cpuCores * 1000,
    gpu_count: draft.gpuCount,
    gpu_vram_bytes: Math.round(draft.gpuVramGiB * GIB),
    network_egress_mbps: Math.max(0, Math.round(draft.egressMbps)),
    max_concurrent_jobs: draft.maxJobs,
    max_sandboxes: draft.maxSandboxes,
    low_priority_background: true,
    ...(draft.paidQuotesEnabled
      ? {
          pricing: {
            asset: PROVIDER_CREDIT_ASSET,
            compute_micro_per_minute: Math.max(0, Math.round(draft.computeMicroPerMin)),
            storage_micro_per_gib_day: Math.max(0, Math.round(draft.storageMicroPerGiBDay)),
            egress_micro_per_gib: Math.max(0, Math.round(draft.egressMicroPerGiB)),
            quote_ttl_seconds: Math.min(ttlSec, 3600),
          },
        }
      : {}),
    reachability,
  };
  return { ok: true, offer, reach: chooseReachPath(reachability) };
}
