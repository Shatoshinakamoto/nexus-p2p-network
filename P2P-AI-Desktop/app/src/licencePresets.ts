/**
 * licencePresets.ts -- ChooseALicense-style three-door presets & live usable-share calculator for desktop (ADR-056 P3).
 *
 * Security: uses only the compiled-in registry mirror (licence.ts); the Go gateway remains the enforcer.
 */
import { LICENCES, type UnknownPolicy } from "./licence.ts";

export interface PresetDoor {
  id: "simple-permissive" | "community-commercial" | "copyleft-strict" | "research-nc" | "train-outputs";
  title: string;
  summary: string;
  accepted: string[];
  required: string[];
  denyUse: string[];
  unknown: UnknownPolicy;
  onUnresolved: UnknownPolicy;
}

const nonSentinel = LICENCES.filter((l) => !l.sentinel);
const idsWithFlag = (flag: string) => nonSentinel.filter((l) => l.flags.includes(flag)).map((l) => l.id);
const idsWithoutFlags = (...forbidden: string[]) =>
  nonSentinel.filter((l) => !forbidden.some((f) => l.flags.includes(f))).map((l) => l.id);

export const PERMISSIVE_IDS = idsWithFlag("permissive");
export const COPYLEFT_IDS = idsWithFlag("copyleft");
export const COMMERCIAL_OPEN_WEIGHTS_IDS = idsWithoutFlags("non-commercial", "no-host");
export const STRICT_OPEN_IDS = [...PERMISSIVE_IDS, ...COPYLEFT_IDS];
export const RESEARCH_HOSTABLE_IDS = idsWithoutFlags("no-host");
export const TRAIN_SAFE_IDS = idsWithoutFlags("non-commercial", "no-host", "distill-derivative", "use-restrictions", "rail");

export const LICENCE_PRESET_DOORS: readonly PresetDoor[] = [
  {
    id: "simple-permissive",
    title: "Simple & permissive",
    summary: "MIT / Apache-2.0 / BSD style. Free for commercial products; minimal notices only.",
    accepted: PERMISSIVE_IDS,
    required: ["commercial-allowed"],
    denyUse: [],
    unknown: "ask",
    onUnresolved: "ask",
  },
  {
    id: "community-commercial",
    title: "Open weights (commercial)",
    summary: "Permissive + copyleft + Llama, Gemma, Qwen, DeepSeek. Excludes research-only & MNPL.",
    accepted: COMMERCIAL_OPEN_WEIGHTS_IDS,
    required: [],
    denyUse: [],
    unknown: "stop",
    onUnresolved: "stop",
  },
  {
    id: "copyleft-strict",
    title: "Open & share-alike",
    summary: "Strict OSI permissive & copyleft only (no open-weights policy terms).",
    accepted: STRICT_OPEN_IDS,
    // No required property: the registry marks copyleft licences without "commercial-allowed", so requiring it refused
    // every copyleft model this preset names.
    required: [],
    denyUse: [],
    unknown: "stop",
    onUnresolved: "stop",
  },
  {
    id: "train-outputs",
    title: "Train on outputs",
    summary: "Commercial use with training permitted; excludes use-restricted & distill-restricted weights.",
    accepted: TRAIN_SAFE_IDS,
    required: [],
    denyUse: ["train"],
    unknown: "stop",
    onUnresolved: "stop",
  },
  {
    id: "research-nc",
    title: "Research (non-commercial)",
    summary: "Allows research-only licences too (e.g. Qwen Research, CC-BY-NC); still blocks MNPL no-host.",
    accepted: RESEARCH_HOSTABLE_IDS,
    required: [],
    denyUse: [],
    unknown: "stop",
    onUnresolved: "stop",
  },
];

export interface DesktopCatalogModel {
  id: string;
  licence?: string | null;
}

const byId = new Map<string, readonly string[]>(LICENCES.map((l) => [l.id, l.flags]));
const spdxToId = new Map<string, string>(
  LICENCES.filter((l) => !l.sentinel).map((l) => [l.spdx.toLowerCase(), l.id]),
);

function resolveId(raw: string | null | undefined): string {
  const v = (raw ?? "").trim().toLowerCase();
  if (!v || v === "unknown" || v === "noassertion") return "unknown";
  if (byId.has(v)) return v;
  return spdxToId.get(v) ?? "unknown";
}

export function computeUsableShare(
  models: readonly DesktopCatalogModel[],
  sel: { required: readonly string[]; accepted: readonly string[]; denyUse: readonly string[]; unknown: UnknownPolicy; onUnresolved: UnknownPolicy },
  sharedNetwork = true,
): { usable: number; total: number; pct: number; usableIds: string[] } {
  const usableIds: string[] = [];
  const allowUnknown = sel.unknown === "allow-this-request" || sel.onUnresolved === "allow-this-request";
  for (const m of models) {
    const id = resolveId(m.licence);
    if (id === "unknown") {
      if (allowUnknown) usableIds.push(m.id);
      continue;
    }
    const flags = byId.get(id) ?? [];
    if (sharedNetwork && flags.includes("no-host")) continue;
    if (sel.required.some((r) => !flags.includes(r))) continue;
    // As the gateway judges it: an empty accepted list matches no known licence.
    if (!sel.accepted.includes(id)) continue;
    if (sel.denyUse.includes("train") && (flags.includes("use-restrictions") || flags.includes("rail"))) continue;
    usableIds.push(m.id);
  }
  const total = models.length;
  const usable = usableIds.length;
  return { usable, total, pct: total > 0 ? Math.round((usable / total) * 100) : 0, usableIds };
}
