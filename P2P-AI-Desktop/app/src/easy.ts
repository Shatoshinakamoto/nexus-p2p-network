/**
 * easy.ts -- the pure rules behind the easy-to-use controls (UIX-30): which pages the simple view shows, how the
 * sidebar groups them, what Home offers to do, what the search finds, and which choices a field suggests.
 *
 * Purpose: every field that used to need an exact name, path or number offers choices the app already knows, and still
 * takes typed text. No DOM and no React, so it runs under `node --test`.
 * Trust boundary: model names, digests and node names come from the gateway, the nodes and Ollama (untrusted). They
 * are only copied into text fields, shown as React text, and checked again in Rust when used (CWE-20, CWE-79).
 * Security: a suggested file name keeps letters, digits, dot, dash and underscore only, so a person's or node's name can
 * never add a folder to a path (CWE-22). The stored view level is read through an allow-list. Matching is plain text,
 * never a regex made from typed text (CWE-1333). Lists are cut to a fixed length (CWE-400).
 */
import type { OptionDef } from "./model.ts";
import { pagesFor, type PageDef, type PageId, type Role } from "./view.ts";

// ------------------------------------------------------------------ view level and sidebar

/** "simple" shows the everyday pages; "all" shows every page. Nothing is switched off by either. */
export type Level = "simple" | "all";
export const LEVEL_KEY = "p2p-ai.level";

/** Reads the stored level. Security: allow-list only (CWE-20); anything else is the simple view. */
export function readLevel(raw: string | null): Level {
  return raw === "all" ? "all" : "simple";
}

/** The pages of the simple view: what a person needs to lend a computer, run a gateway and use it. */
const SIMPLE: ReadonlySet<PageId> = new Set<PageId>(["home", "models", "activity", "coding", "overview", "nodes", "keys", "usage", "account", "setup", "settings"]);

export interface PageGroup { label: string; pages: PageDef[] }
const GROUPS: readonly [string, readonly PageId[]][] = [
  ["This computer", ["home", "models", "activity", "files", "pages", "hosting", "coding"]],
  ["Your gateway", ["overview", "nodes", "keys", "usage", "payments", "jobs", "tools", "catalog", "explain", "audit", "federation", "gwsettings"]],
  ["Automation", ["agents", "waits", "missions", "experimental"]],
  ["Connection and safety", ["network", "connectivity", "security", "containers"]],
];

/**
 * The sidebar's groups for a role and level. The page that is open is always listed, so a page reached by search or
 * from Home never leaves the sidebar without a marked entry.
 */
export function sidebarGroups(role: Role, level: Level, current: PageId): PageGroup[] {
  const allowed = pagesFor(role).filter((p) => !p.bottom && (level === "all" || SIMPLE.has(p.id) || p.id === current));
  return GROUPS
    .map(([label, ids]) => ({ label, pages: ids.flatMap((id) => allowed.filter((p) => p.id === id)) }))
    .filter((g) => g.pages.length > 0);
}

/** How many pages the simple view leaves out for this role (0 in the full view). */
export function hiddenCount(role: Role, level: Level, current: PageId): number {
  const shown = sidebarGroups(role, level, current).reduce((n, g) => n + g.pages.length, 0);
  return pagesFor(role).filter((p) => !p.bottom).length - shown;
}

// ------------------------------------------------------------------ goals and search

export interface Goal { title: string; text: string; page: PageId; roles: readonly Role[] }
/** What people come to do, in their words, and the page that does it. */
export const GOALS: readonly Goal[] = [
  { title: "Lend this computer", text: "Import a join file or let the app find a gateway, then press Set up and Start.", page: "setup", roles: ["node"] },
  { title: "Set up my own gateway", text: "Pick what it offers, then press Set up and Start.", page: "setup", roles: ["both", "gateway"] },
  { title: "Invite someone's computer", text: "Write a join file, then approve the node when it appears.", page: "nodes", roles: ["both", "gateway"] },
  { title: "Give someone access", text: "Make a key with a monthly limit and send its file.", page: "keys", roles: ["both", "gateway"] },
  { title: "Choose which models run here", text: "See what Ollama holds, its size, and what is in memory now.", page: "models", roles: ["node", "both"] },
  { title: "Use the network from a coding agent", text: "Point Claude Code or Codex CLI at a gateway.", page: "coding", roles: ["node", "both", "gateway"] },
  { title: "See what this computer did", text: "Every command the gateway sent, and how it ended.", page: "activity", roles: ["node", "both"] },
  { title: "See how much is used", text: "Tokens this month, the top models and what the network saved.", page: "usage", roles: ["both", "gateway"] },
  { title: "Fix a connection", text: "Check whether others can reach this computer without a forwarded port.", page: "connectivity", roles: ["node", "both", "gateway"] },
];
export function goalsFor(role: Role): Goal[] { return GOALS.filter((g) => g.roles.includes(role)); }

export interface Found { key: string; title: string; text: string; page: PageId }
/**
 * What the search box finds: goals and pages of this role whose words contain every typed word. A title that starts
 * with the text comes first. Hidden pages are found too: the simple view hides them from the sidebar only.
 */
export function search(role: Role, query: string): Found[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const all: Found[] = [
    ...pagesFor(role).map((p) => ({ key: `page:${p.id}`, title: p.label, text: p.sub, page: p.id })),
    ...goalsFor(role).map((g) => ({ key: `goal:${g.title}`, title: g.title, text: g.text, page: g.page })),
  ];
  const hit = all.filter((f) => { const t = `${f.title} ${f.text}`.toLowerCase(); return words.every((w) => t.includes(w)); });
  if (words.length === 0) return hit;
  const rank = (f: Found) => { const t = f.title.toLowerCase(); return t.startsWith(words[0]) ? 0 : words.every((w) => t.includes(w)) ? 1 : 2; };
  return hit.map((f, i) => ({ f, i })).sort((a, b) => rank(a.f) - rank(b.f) || a.i - b.i).map((x) => x.f);
}

// ------------------------------------------------------------------ choices for fields

/** One suggestion of a field: the text it fills in, and what the list says about it. */
export interface Choice { value: string; label?: string; note?: string }
/** Most entries a list keeps, whatever the gateway sends (CWE-400). */
export const MAX_CHOICES = 300;

/** Plain numbers as choices, with an optional note for each. */
export const numbers = (...n: (number | [number, string])[]): Choice[] =>
  n.map((x) => (Array.isArray(x) ? { value: String(x[0]), label: x[1] } : { value: String(x) }));

export const HOURS = numbers([1, "1 hour"], [24, "1 day"], [72, "3 days"], [168, "1 week"], [720, "30 days"]);
export const MONTHLY_TOKENS: Choice[] = [{ value: "", label: "Gateway's default" }, ...numbers([100_000, "100 thousand, light use"], [1_000_000, "1 million"], [5_000_000, "5 million"], [20_000_000, "20 million, heavy use"])];
export const CONTEXTS = numbers([8192, "8 thousand"], [32768, "33 thousand"], [131072, "131 thousand"], [262144, "262 thousand"], [1_000_000, "1 million"]);

/** Choices whose value or label contains the typed text; everything when nothing is typed. Values are kept once. */
export function filterChoices(list: readonly Choice[], typed: string): Choice[] {
  const q = typed.trim().toLowerCase();
  const seen = new Set<string>();
  const out: Choice[] = [];
  for (const c of list) {
    if (out.length >= MAX_CHOICES) break;
    if (seen.has(c.value) || (q && !`${c.value} ${c.label ?? ""} ${c.note ?? ""}`.toLowerCase().includes(q))) continue;
    seen.add(c.value);
    out.push(c);
  }
  return out;
}

/** The part of a comma-separated field being typed (after the last comma). */
export function lastItem(text: string): string { return text.slice(text.lastIndexOf(",") + 1).trim(); }

/** Puts a picked value into a comma-separated field: finished entries stay, the one being typed is replaced. */
export function pickInto(text: string, picked: string, typing: boolean): string {
  const items = text.split(",").map((s) => s.trim()).filter(Boolean);
  if (typing && lastItem(text) !== "") items.pop();
  if (picked && !items.includes(picked)) items.push(picked);
  return items.join(", ");
}

/**
 * One step up or down from what the field holds, inside its limits. A blank or unreadable field starts at the lowest
 * value (or 0). Decimals keep the step's precision, so 0.1 steps never show 0.30000000000000004.
 */
export function stepNumber(text: string, dir: 1 | -1, o: { min?: number; max?: number; step?: number }): string {
  const step = o.step && o.step > 0 ? o.step : 1;
  const now = Number(text);
  let n = text.trim() === "" || !Number.isFinite(now) ? (o.min ?? 0) : now + dir * step;
  if (o.min !== undefined) n = Math.max(o.min, n);
  if (o.max !== undefined) n = Math.min(o.max, n);
  const digits = (String(step).split(".")[1] ?? "").length;
  return digits ? String(Number(n.toFixed(digits))) : String(n);
}

/**
 * A file name to suggest in the system's Save window: "Alice M." and "key" give "Alice-M.key".
 * Security: letters, digits, dot, dash and underscore only, no leading or trailing dot, so the name can hold no folder,
 * drive or "..", and no Windows-reserved character (CWE-22).
 */
export function suggestFileName(name: string, ext: string, fallback: string): string {
  const clean = name.normalize("NFKD").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "").slice(0, 60);
  return `${clean || fallback}.${ext}`;
}

/** What the model lists are made from; every part may be missing. */
export interface ModelSources {
  catalog?: readonly { name: string; digest: string; vram_gb?: number }[];
  nodes?: readonly { node_name: string; models: readonly string[] }[];
  local?: readonly { name: string; digest: string; parameter_size: string; quantization: string }[];
}

/** Every model name the app knows, once each, with where it was seen. */
export function modelChoices(s: ModelSources): Choice[] {
  const at = new Map<string, string[]>();
  const add = (name: string, where: string) => {
    if (!name || name.length > 200) return;
    const w = at.get(name) ?? [];
    if (!w.includes(where)) w.push(where);
    at.set(name, w);
  };
  for (const m of s.catalog ?? []) add(m.name, "in the gateway's catalog");
  for (const m of s.local ?? []) add(m.name, ["on this computer", m.parameter_size, m.quantization].filter(Boolean).join(", "));
  for (const n of s.nodes ?? []) for (const m of n.models) add(m, `on ${n.node_name || "a node"}`);
  return [...at].slice(0, MAX_CHOICES).map(([value, w]) => ({ value, note: w.length > 3 ? `${w.slice(0, 3).join("; ")} and ${w.length - 3} more` : w.join("; ") }));
}

/** The known digests of one model: the catalog's pin first, then this computer's copy. */
export function digestChoices(s: ModelSources, model: string): Choice[] {
  const name = model.trim();
  const norm = (d: string) => (/^[0-9a-f]{64}$/.test(d) ? `sha256:${d}` : d);
  const out: Choice[] = [{ value: "", label: "Let the gateway choose", note: "its catalog's pin, or what another node reports" }];
  for (const m of s.catalog ?? []) if (m.name === name && m.digest) out.push({ value: norm(m.digest), note: "the gateway catalog's pin" });
  for (const m of s.local ?? []) if (m.name === name && m.digest) out.push({ value: norm(m.digest), note: "this computer's copy" });
  return filterChoices(out, "");
}

/** Suggestions for a Setup option, by its id. The options list's own pattern and range still decide what is valid. */
export function optionChoices(o: Pick<OptionDef, "id" | "type" | "range">, ctx: { cpus: number | null }): Choice[] {
  const fit = (list: Choice[]) => list.filter((c) => { const n = Number(c.value); return n >= (o.range?.min ?? -Infinity) && n <= (o.range?.max ?? Infinity); });
  switch (o.id) {
    case "windows-ram": return fit(numbers([4, "4 GB, the least"], [8, "8 GB"], [16, "16 GB"], [32, "32 GB"]));
    case "windows-cpus": return fit(numbers(2, 4, 8, 16).filter((c) => ctx.cpus === null || Number(c.value) <= ctx.cpus));
    case "windows-disk": return fit(numbers([64, "64 GB, the least"], [128, "128 GB"], [256, "256 GB"], [512, "512 GB"]));
    case "windows-prepare-minutes": return fit(numbers([60, "1 hour"], [120, "2 hours"], [240, "4 hours"], [480, "8 hours"]));
    case "split-at": return [{ value: "auto", note: "about 70 percent on the first GPU" }];
    case "split-gpus": return [{ value: "0,1", note: "the first two cards" }, { value: "1,0", note: "the same two, second card first" }];
    case "operator-audience": return [{ value: "p2p-ai-directory", note: "the usual directory audience" }];
    default: return [];
  }
}

/** The kind of file a Setup option asks for; the system's window then lists only those. */
export function optionFileKind(id: string): "gguf" | "cert" | "join" | "any" {
  return id === "split-model-file" ? "gguf" : id === "ca-file" ? "cert" : id === "also-join" ? "join" : "any";
}

// ------------------------------------------------------------------ gateway settings

/** The part of a gateway setting the picker needs. */
export interface SettingLike { key: string; kind: string; default: string; min: number | null; max: number | null; options: readonly string[]; help: string }

/** Settings a person can add here. Secrets are set in Setup and refused by Rust, so they are not offered. */
export function settingChoices(list: readonly SettingLike[]): Choice[] {
  return list.filter((s) => s.kind !== "secret").map((s) => ({ value: s.key, note: s.help }));
}
/** The values to offer for one setting: its options, on or off, or numbers around its default. */
export function settingValues(s: SettingLike): Choice[] {
  if (s.options.length > 0) return s.options.map((value) => ({ value, note: value === s.default ? "default" : undefined }));
  if (s.kind === "bool" || s.default === "true" || s.default === "false") return ["true", "false"].map((value) => ({ value, label: value === "true" ? "On" : "Off", note: value === s.default ? "default" : undefined }));
  const d = Number(s.default);
  if (s.default.trim() === "" || !Number.isInteger(d) || d <= 0) return s.default ? [{ value: s.default, note: "default" }] : [];
  return [...new Set([Math.max(1, Math.floor(d / 2)), d, d * 2, d * 5])]
    .filter((n) => n >= (s.min ?? -Infinity) && n <= (s.max ?? Infinity))
    .map((n) => ({ value: String(n), note: n === d ? "default" : undefined }));
}
/** Adds NAME=value lines to the text, replacing a line that already sets the same name. */
export function putSettings(text: string, pairs: readonly (readonly [string, string])[]): string {
  const bare = (k: string) => k.trim().replace(/^GATEWAY_/, "");
  const set = new Set(pairs.map(([k]) => bare(k)));
  const kept = text.split("\n").filter((l) => l.trim() !== "" && (l.trim().startsWith("#") || !set.has(bare(l.split("=")[0]))));
  // SECURITY: one pair is one line; a line break in a value could otherwise add a second setting (CWE-93).
  return [...kept, ...pairs.map(([k, v]) => `${bare(k)}=${v.replace(/[\r\n]+/g, " ")}`)].join("\n");
}
