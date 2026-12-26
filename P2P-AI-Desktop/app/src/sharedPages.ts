/**
 * sharedPages.ts -- the pure logic of the "Shared pages" page (no DOM, no React), run under `node --test`.
 *
 * Purpose: what a key press or a button means for the blocks of a page, as changes that `p2phost page edit` takes; and the state
 * of a page in words (docs/features/shared-pages.md, plan row DSV-30).
 * Trust boundary: text that other members wrote, and JSON from our own program. Nothing here builds HTML; the page renders every
 * value as React text (CWE-79). Rust and p2phost check every change again (CWE-20, CWE-602).
 */
import type { DocKind, PageBlock, PageBlockText, PageEdit, SharedPage } from "./ipc.ts";

/** The kinds of blocks, by the names of the program (shareddoc/page.go). */
export const KINDS: readonly { id: string; label: string }[] = [
  { id: "p", label: "Text" }, { id: "h1", label: "Heading 1" }, { id: "h2", label: "Heading 2" }, { id: "h3", label: "Heading 3" },
  { id: "li", label: "List" }, { id: "ol", label: "Numbered list" }, { id: "todo", label: "To-do" }, { id: "quote", label: "Quote" },
  { id: "code", label: "Code" }, { id: "rule", label: "Line" },
];
const LISTS = ["li", "ol", "todo"];
export const isList = (kind: string): boolean => LISTS.includes(kind);
export const MAX_INDENT = 6;

/** The content of a block without its name and history. */
export const content = (b: PageBlockText): PageBlockText => ({ kind: b.kind, text: b.text, indent: b.indent ?? 0, done: b.done ?? false });
/** The change that gives block b new content. b is what the person saw, so a change of somebody else in between is kept. */
export const setBlock = (b: PageBlock, change: Partial<PageBlockText>): PageEdit => ({ do: "set", id: b.id, rev: b.rev, block: { ...content(b), ...change } });

const MARKS: readonly [RegExp, Partial<PageBlockText>][] = [
  [/^# /, { kind: "h1" }], [/^## /, { kind: "h2" }], [/^### /, { kind: "h3" }], [/^[-*] /, { kind: "li" }], [/^1[.)] /, { kind: "ol" }],
  [/^\[ ?\] /, { kind: "todo" }], [/^> /, { kind: "quote" }],
];
/** Typing a Markdown mark at the start of a text block changes its kind, like "- " for a list. Null when there is none. */
export function typedMark(b: PageBlockText): PageBlockText | null {
  if (b.kind !== "p") return null;
  const m = MARKS.find(([re]) => re.test(b.text));
  return m ? { ...content(b), ...m[1], text: b.text.replace(m[0], "") } : null;
}

/**
 * Enter at a place in the text: the text after it goes into a new block below, of the same kind in a list and plain otherwise.
 * In an empty list item, Enter ends the list. Returns the changes; `added` is the number of the change that makes the new block, or -1.
 */
export function enter(b: PageBlock, text: string, from: number, to: number): { edits: PageEdit[]; added: number } {
  if (isList(b.kind) && text === "") return { edits: [setBlock(b, { kind: "p", text: "", indent: 0, done: false })], added: -1 };
  const block: PageBlockText = isList(b.kind) ? { kind: b.kind, text: text.slice(to), indent: b.indent ?? 0, done: false } : { kind: "p", text: text.slice(to) };
  const edits: PageEdit[] = [];
  if (text.slice(0, from) !== b.text) edits.push(setBlock(b, { text: text.slice(0, from) }));
  edits.push({ do: "add", after: b.id, block });
  return { edits, added: edits.length - 1 };
}

/** The change that moves the block one place up (-1) or down (1), or null at the end of the page. */
export function moveBlock(blocks: readonly PageBlock[], id: string, by: -1 | 1): PageEdit | null {
  const i = blocks.findIndex((b) => b.id === id);
  if (i < 0 || i + by < 0 || i + by >= blocks.length) return null;
  return { do: "move", id, after: by === 1 ? blocks[i + 1].id : blocks[i - 2]?.id ?? "" };
}

/** The number in front of block i of a numbered list. */
export function numberOf(blocks: readonly PageBlockText[], i: number): number {
  const indent = blocks[i].indent ?? 0;
  let n = 1;
  for (let j = i - 1; j >= 0; j--) {
    const b = blocks[j];
    if (!isList(b.kind) || (b.indent ?? 0) < indent) break;
    if ((b.indent ?? 0) > indent) continue;
    if (b.kind !== "ol") break;
    n++;
  }
  return n;
}

/** Where the changes of this page are, in one sentence. now is in milliseconds. */
export function pageState(p: SharedPage, now: number): { tone: "ok" | "warn" | "err" | "muted"; text: string } {
  if (p.removed) return { tone: "err", text: "You are no longer a member. This copy stays on this computer." };
  if (p.providers === 0) return { tone: "muted", text: "Only on this computer." };
  if (p.synced === 0) return { tone: "warn", text: "Not sent to a provider yet." };
  const min = Math.max(0, Math.floor((now / 1000 - p.synced) / 60));
  const when = min < 1 ? "just now" : min < 60 ? `${min} min ago` : new Date(p.synced * 1000).toLocaleString();
  return p.waiting ? { tone: "warn", text: `Changes wait to be sent. Last sync ${when}.` } : { tone: "ok", text: `Up to date, ${when}.` };
}

const ROLES: Record<string, string> = { owner: "Owner", editor: "Can write", reader: "Can read" };
export const roleText = (role: string): string => ROLES[role] ?? "Unknown";

/** What a sync could not use, from the answer of `p2phost page sync`: the names of members and providers with the reason. */
export function syncProblems(data: unknown): string[] {
  const d = data as { problems?: unknown; providers?: unknown } | null;
  const out = Array.isArray(d?.problems) ? d.problems.map(String) : [];
  for (const r of Array.isArray(d?.providers) ? (d.providers as { provider?: string; ok?: boolean; error?: string }[]) : []) {
    if (r.ok !== true) out.push(`Provider ${String(r.provider).slice(0, 8)}: ${r.error || "no answer"}`);
  }
  return out;
}

export const KIND_NAMES: Readonly<Record<DocKind, string>> = { page: "Page", table: "Table", canvas: "Canvas" };
/** The files that a kind of document can be written as (shareddoc Export). */
export function exportsOf(kind: DocKind): { format: "md" | "html" | "csv" | "svg"; label: string }[] {
  const page = { format: "html" as const, label: "Save as web page" };
  if (kind === "table") return [{ format: "csv", label: "Save as CSV" }, page];
  if (kind === "canvas") return [{ format: "svg", label: "Save as SVG picture" }, page];
  return [{ format: "md", label: "Save as Markdown" }, page];
}
/** What can be exported alone: a view of a table or a frame of a canvas. */
export const partsToExport = (p: SharedPage): { id: string; name: string }[] => (p.parts ?? [])
  .filter((x) => (p.kind === "table" ? x.is === "view" : x.is === "shape" && x.fields.kind === "frame"))
  .map((x, i) => ({ id: x.id, name: (p.kind === "table" ? x.fields.name : x.fields.text) || `${p.kind === "table" ? "View" : "Frame"} ${i + 1}` }));
