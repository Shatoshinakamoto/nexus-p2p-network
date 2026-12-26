/**
 * lib/licence-presets.ts -- ChooseALicense-style three-door presets & live usable-share calculator (ADR-056 P3).
 *
 * Security: pure UI selection helpers using only the static compiled-in registry mirror (CWE-20).
 * The Go gateway remains the sole authorization enforcer (CWE-863, NIST AC-3).
 */
import { LICENCES, type LicenceBlock, type UnknownPolicy } from "@/lib/licence";

export type PresetDoor = {
  id: "simple-permissive" | "community-commercial" | "copyleft-strict" | "research-nc" | "train-outputs";
  title: string;
  summary: string;
  block: LicenceBlock;
};

const nonSentinel = LICENCES.filter((l) => !("sentinel" in l && l.sentinel));
const idsWithFlag = (flag: string) => nonSentinel.filter((l) => (l.flags as readonly string[]).includes(flag)).map((l) => l.id);
const idsWithoutFlags = (...forbidden: string[]) =>
  nonSentinel.filter((l) => !forbidden.some((f) => (l.flags as readonly string[]).includes(f))).map((l) => l.id);

export const PERMISSIVE_IDS = idsWithFlag("permissive");
export const COPYLEFT_IDS = idsWithFlag("copyleft");
export const COMMERCIAL_OPEN_WEIGHTS_IDS = idsWithoutFlags("non-commercial", "no-host");
export const STRICT_OPEN_IDS = [...PERMISSIVE_IDS, ...COPYLEFT_IDS];
export const RESEARCH_HOSTABLE_IDS = idsWithoutFlags("no-host");
export const TRAIN_SAFE_IDS = idsWithoutFlags("non-commercial", "no-host", "distill-derivative", "use-restrictions", "rail");

/** ChooseALicense three-door presets + research / training presets (ADR-056 P3). */
export const LICENCE_PRESET_DOORS: readonly PresetDoor[] = [
  {
    id: "simple-permissive",
    title: "Simple & permissive",
    summary: "MIT / Apache-2.0 / BSD style. Free for commercial products; minimal notices only.",
    block: {
      required: ["commercial-allowed"],
      accepted: PERMISSIVE_IDS,
      unknown: "ask",
      on_unresolved: "ask",
    },
  },
  {
    id: "community-commercial",
    title: "Open weights (commercial)",
    summary: "Permissive + copyleft + Llama, Gemma, Qwen, DeepSeek. Excludes research-only & MNPL.",
    block: {
      accepted: COMMERCIAL_OPEN_WEIGHTS_IDS,
      unknown: "stop",
      on_unresolved: "stop",
    },
  },
  {
    id: "copyleft-strict",
    title: "Open & share-alike",
    summary: "Strict OSI permissive & copyleft only (no open-weights policy terms).",
    // No required property: the registry marks copyleft licences without "commercial-allowed", so requiring it refused
    // every copyleft model this preset names.
    block: {
      accepted: STRICT_OPEN_IDS,
      unknown: "stop",
      on_unresolved: "stop",
    },
  },
  {
    id: "train-outputs",
    title: "Train on outputs",
    summary: "Commercial use with training permitted; excludes use-restricted & distill-restricted weights.",
    block: {
      required: ["commercial-allowed"],
      accepted: TRAIN_SAFE_IDS,
      deny_use: ["train"],
      unknown: "stop",
      on_unresolved: "stop",
    },
  },
  {
    id: "research-nc",
    title: "Research (non-commercial)",
    summary: "Allows research-only licences too (e.g. Qwen Research, CC-BY-NC); still blocks MNPL no-host.",
    block: {
      accepted: RESEARCH_HOSTABLE_IDS,
      unknown: "stop",
      on_unresolved: "stop",
    },
  },
];

export type CatalogModelLicence = {
  id: string;
  licence?: string | null;
  available?: boolean;
};

export type UsableShare = {
  usable: number;
  total: number;
  pct: number;
  usableIds: string[];
};

const byId = new Map<string, { flags: readonly string[] }>(
  LICENCES.map((l) => [l.id, { flags: l.flags }]),
);
const spdxToId = new Map<string, string>(
  LICENCES.filter((l) => !("sentinel" in l && l.sentinel)).map((l) => [l.spdx.toLowerCase(), l.id]),
);

function resolveModelLicenceId(raw: string | null | undefined): string {
  const v = (raw ?? "").trim().toLowerCase();
  if (!v || v === "unknown" || v === "noassertion") return "unknown";
  if (byId.has(v)) return v;
  return spdxToId.get(v) ?? "unknown";
}

function modelMatchesBlock(rawLicence: string | null | undefined, block: {
  required?: readonly string[];
  accepted?: readonly string[];
  unknown?: UnknownPolicy;
  deny_use?: readonly string[];
  on_unresolved?: UnknownPolicy;
}, sharedNetwork = true): boolean {
  const id = resolveModelLicenceId(rawLicence);
  const allowUnknown = block.unknown === "allow-this-request" || block.on_unresolved === "allow-this-request";
  if (id === "unknown") {
    return allowUnknown;
  }
  const flags = new Set<string>(byId.get(id)?.flags ?? []);
  if (sharedNetwork && flags.has("no-host")) {
    return false;
  }
  for (const r of block.required ?? []) {
    if (!flags.has(r)) return false;
  }
  // As the gateway judges it (internal/licence Evaluate): with a rule, a model needs its licence in the accepted list, so
  // an empty list matches no known licence.
  if (!block.accepted?.includes(id)) {
    return false;
  }
  if (block.deny_use?.includes("train") && (flags.has("use-restrictions") || flags.has("rail"))) {
    return false;
  }
  return true;
}

/** Computes how many currently listed models satisfy the current licence selection. */
export function computeUsableShare(
  models: readonly CatalogModelLicence[],
  block: {
    required?: readonly string[];
    accepted?: readonly string[];
    unknown?: UnknownPolicy;
    deny_use?: readonly string[];
    on_unresolved?: UnknownPolicy;
  },
  sharedNetwork = true,
): UsableShare {
  const active = models.filter((m) => m.available !== false);
  const usableIds: string[] = [];
  for (const m of active) {
    if (modelMatchesBlock(m.licence, block, sharedNetwork)) {
      usableIds.push(m.id);
    }
  }
  const total = active.length;
  const usable = usableIds.length;
  const pct = total > 0 ? Math.round((usable / total) * 100) : 0;
  return { usable, total, pct, usableIds };
}
