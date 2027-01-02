// File: P2P-AI-Web/TypeScript/src/lib/licence-detect.ts
/**
 * Project licence detection for the licence checkbox panel (LIC-8, brainstorm page 12 §2.1-2.3).
 *
 * Purpose: a person picks their project's LICENSE / package.json / Cargo.toml / pyproject.toml in
 * the panel; this module identifies the project's licence and suggests which MODEL licences fit it,
 * so the checkboxes can be pre-ticked. The person still reviews them; the gateway still enforces.
 *
 * Trust boundary: the file contents are untrusted text chosen by the person in a file picker. They
 * are read client-side only (never uploaded), truncated to 256 KiB, matched by plain substring
 * search (no regex on untrusted text, no eval, no HTML rendering), and only registry ids come out.
 *
 * Security:
 *   - CWE-20 fail closed: two sources that disagree, two licence texts in one file, an SPDX
 *     expression with several licences, or an unmapped id give "unknown" and suggest nothing.
 *   - CWE-400: per-file cap MAX_TEXT_BYTES and at most MAX_FILES files.
 *   - CWE-863 / NIST AC-6: the suggestion only pre-fills the producer; it never widens what the
 *     gateway allows (the gateway validates the produced block).
 *   - Mirrors nexus-engine crates/nexus-detect/src/licence_detect.rs and the CLI
 *     P2P-AI-Clients/Go/cmd/p2pai/project_licence.go (same fingerprints and suggestion table).
 *   - No dependency added.
 */
import { LICENCES } from "@/lib/licence";

export const MAX_TEXT_BYTES = 256 * 1024;
export const MAX_FILES = 8;

/** Phrases that must all appear (lower-cased, whitespace collapsed). Most specific first. */
export const LICENCE_FINGERPRINTS: readonly { id: string; phrases: readonly string[] }[] = [
  { id: "agpl-3.0", phrases: ["gnu affero general public license", "version 3"] },
  { id: "lgpl-3.0", phrases: ["gnu lesser general public license", "version 3"] },
  { id: "gpl-3.0", phrases: ["gnu general public license", "version 3"] },
  { id: "apache-2.0", phrases: ["apache license", "version 2.0"] },
  { id: "mit", phrases: ["permission is hereby granted, free of charge"] },
  { id: "bsd-3-clause", phrases: ["redistribution and use in source and binary forms", "neither the name of"] },
  { id: "cc0-1.0", phrases: ["cc0 1.0 universal"] },
  { id: "cc-by-nc-sa-4.0", phrases: ["attribution-noncommercial-sharealike 4.0"] },
  { id: "cc-by-nc-4.0", phrases: ["attribution-noncommercial 4.0"] },
  { id: "cc-by-sa-4.0", phrases: ["attribution-sharealike 4.0"] },
  { id: "cc-by-4.0", phrases: ["attribution 4.0 international"] },
  { id: "openrail++", phrases: ["openrail++"] },
  { id: "creativeml-openrail-m", phrases: ["creativeml open rail-m"] },
  { id: "llama3.2", phrases: ["llama 3.2 community license"] },
  { id: "llama3.1", phrases: ["llama 3.1 community license"] },
  { id: "llama3.3", phrases: ["llama 3.3 community license"] },
  { id: "llama4", phrases: ["llama 4 community license"] },
  { id: "qwen", phrases: ["qwen license agreement"] },
  { id: "qwen-research", phrases: ["qwen research license agreement"] },
  { id: "stabilityai-ai-community", phrases: ["stability ai community license agreement"] },
  { id: "deepseek", phrases: ["deepseek license agreement"] },
  { id: "mrl", phrases: ["mistral ai research license"] },
  { id: "mnpl-0.1", phrases: ["mistral ai non-production license"] },
  { id: "ltx-2-community", phrases: ["ltx-2 community license agreement"] },
  { id: "ltx-2x-community", phrases: ["ltx-2.x community license agreement"] },
  { id: "gemma", phrases: ["gemma terms of use"] },
  { id: "flux-1-dev-non-commercial-license", phrases: ["flux.1 [dev] non-commercial license"] },
];

const SUBSUMES: Record<string, readonly string[]> = {
  "agpl-3.0": ["gpl-3.0"],
  "lgpl-3.0": ["gpl-3.0"],
  "cc-by-nc-sa-4.0": ["cc-by-4.0", "cc-by-sa-4.0", "cc-by-nc-4.0"],
  "cc-by-nc-4.0": ["cc-by-4.0"],
  "cc-by-sa-4.0": ["cc-by-4.0"],
  // The LTX-2.x agreement names the Apache licence of the CODE; the weights are not under it.
  "ltx-2x-community": ["apache-2.0"],
};

/** What any project can accept without new obligations beyond attribution. */
export const PERMISSIVE_SUGGESTION: readonly string[] = ["apache-2.0", "mit", "bsd-3-clause", "cc0-1.0", "cc-by-4.0"];

const LICENCE_FILE_NAMES = new Set([
  "license", "license.md", "license.txt", "licence", "licence.md", "licence.txt", "copying", "copying.md", "copying.txt",
]);

/** Identify a licence text; "" when none or several unrelated families match. */
export function identifyLicenceText(text: string): string {
  const norm = text.slice(0, MAX_TEXT_BYTES).toLowerCase().split(/\s+/).filter(Boolean).join(" ");
  const hits = LICENCE_FINGERPRINTS.filter((f) => f.phrases.every((p) => norm.includes(p))).map((f) => f.id);
  const sub = new Set(hits.flatMap((h) => SUBSUMES[h] ?? []));
  const kept = hits.filter((h) => !sub.has(h));
  return kept.length === 1 ? kept[0] : "";
}

/** Map one declared id / SPDX id to a registry id; "" for expressions, "other" or unknown ids. */
export function resolveDeclaredLicence(declared: string): string {
  const d = declared.trim().toLowerCase();
  if (!d || d.length > 512) return "";
  const hit = LICENCES.find((l) => !l.sentinel && (l.id === d || l.spdx.toLowerCase() === d));
  return hit ? hit.id : "";
}

function tomlLicence(text: string): string {
  let inTable = false;
  for (const line of text.split("\n").slice(0, 5000)) {
    const t = line.trim();
    if (t.startsWith("[")) {
      inTable = t === "[package]" || t === "[project]" || t === "[tool.poetry]";
      continue;
    }
    const eq = t.indexOf("=");
    if (!inTable || eq < 0 || t.slice(0, eq).trim() !== "license") continue;
    const v = t.slice(eq + 1).trim();
    if (v.startsWith("{")) {
      for (const part of v.replace(/[{}]/g, "").split(",")) {
        const [k, val] = part.split("=");
        if (k?.trim() === "text" && val) return val.trim().replace(/^["']|["']$/g, "");
      }
      return "";
    }
    return v.replace(/^["']|["']$/g, "");
  }
  return "";
}

function packageJsonLicence(text: string): string {
  try {
    const v = JSON.parse(text) as { license?: unknown };
    if (typeof v.license === "string") return v.license;
    if (v.license && typeof v.license === "object" && typeof (v.license as { type?: unknown }).type === "string") {
      return (v.license as { type: string }).type;
    }
  } catch {
    // Not JSON: no evidence (fail closed).
  }
  return "";
}

/** Suggested model licences for a project licence (never pre-ticks use-restricted model terms). */
export function suggestAcceptedFor(project: string): string[] {
  if (!project || project === "unknown") return [];
  const out = [...PERMISSIVE_SUGGESTION];
  const add = (id: string) => {
    if (!out.includes(id)) out.push(id);
  };
  if (["gpl-3.0", "agpl-3.0", "lgpl-3.0", "cc-by-sa-4.0"].includes(project)) add(project);
  if (["cc-by-nc-4.0", "cc-by-nc-sa-4.0"].includes(project)) {
    add("cc-by-nc-4.0");
    add(project);
  }
  return out;
}

export interface ProjectLicence {
  /** Registry id or "unknown". */
  id: string;
  /** "file: declared -> id" lines (file names only). */
  evidence: string[];
  /** Two sources named different licences. */
  conflict: boolean;
  /** Accepted ids to pre-tick ([] when unknown). */
  suggested: string[];
}

/** Detect a project's licence from picked files ({name, text}); see the module header. */
export function detectProjectLicence(files: readonly { name: string; text: string }[]): ProjectLicence {
  const found = new Set<string>();
  const evidence: string[] = [];
  for (const f of files.slice(0, MAX_FILES)) {
    // SECURITY (CWE-200): keep only the base name of whatever the picker reports.
    const name = f.name.split(/[\\/]/).pop()?.slice(0, 64) ?? "";
    const text = f.text.slice(0, MAX_TEXT_BYTES);
    const low = name.toLowerCase();
    let declared = "";
    let id = "";
    if (low === "package.json") {
      declared = packageJsonLicence(text);
      id = resolveDeclaredLicence(declared);
    } else if (low === "cargo.toml" || low === "pyproject.toml") {
      declared = tomlLicence(text);
      id = resolveDeclaredLicence(declared);
    } else if (LICENCE_FILE_NAMES.has(low)) {
      declared = "licence text";
      id = identifyLicenceText(text);
    } else {
      continue;
    }
    if (!declared) continue;
    if (id) found.add(id);
    evidence.push(`${name}: ${declared.slice(0, 80)} -> ${id || "unknown"}`);
  }
  const ids = [...found].sort();
  if (ids.length === 1) return { id: ids[0], evidence, conflict: false, suggested: suggestAcceptedFor(ids[0]) };
  return { id: "unknown", evidence, conflict: ids.length > 1, suggested: [] };
}

/** Read picked File objects within the caps (client-side only; nothing is uploaded). */
export async function readPickedFiles(list: FileList | readonly File[]): Promise<{ name: string; text: string }[]> {
  const out: { name: string; text: string }[] = [];
  for (const f of Array.from(list).slice(0, MAX_FILES)) {
    out.push({ name: f.name, text: await f.slice(0, MAX_TEXT_BYTES).text() });
  }
  return out;
}
