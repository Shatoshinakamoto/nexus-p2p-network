/**
 * canvas.ts -- the pure logic of a shared canvas (no DOM, no React), run under `node --test` (plan row DSV-32,
 * docs/features/shared-canvas.md).
 *
 * Purpose: sizes, lines of text, hits, moves and undo of shapes. The screen draws with the same rules as the picture that the
 * program writes (shareddoc/canvas.go): colours, sizes and the wrapping of text must stay the same in both.
 * Trust boundary: shapes that other members made. The program leaves out every field with a wrong value; here a number that
 * cannot be read counts as 0. Nothing here builds HTML or SVG text (CWE-79).
 */
import type { PageEdit, Part } from "./ipc.ts";

/** Names and colours of canvas.go, in the order of the picker. */
export const COLORS: Readonly<Record<string, string>> = {
  black: "#1f2328", grey: "#8b949e", white: "#ffffff", red: "#cf222e", orange: "#e16f24", yellow: "#f5d90a", green: "#2da44e", blue: "#0969da",
  purple: "#8250df", sand: "#fff3c4", sky: "#cfe8ff", mint: "#d3f5dc", rose: "#ffd9dd",
};
export const SIZES: Readonly<Record<string, number>> = { s: 14, m: 18, l: 28, xl: 44 };
export const LINE = 1.3;
export const INSET = 8;
const DARK = ["black", "red", "green", "blue", "purple"];

export type Tool = "select" | "rect" | "ellipse" | "text" | "note" | "line" | "arrow" | "draw" | "frame" | "comment";
export const TOOLS: readonly { id: Tool; label: string; key: string }[] = [
  { id: "select", label: "Select", key: "v" }, { id: "rect", label: "Box", key: "r" }, { id: "ellipse", label: "Ellipse", key: "o" }, { id: "text", label: "Text", key: "t" },
  { id: "note", label: "Note", key: "n" }, { id: "line", label: "Line", key: "l" }, { id: "arrow", label: "Arrow", key: "a" }, { id: "draw", label: "Pen", key: "p" },
  { id: "frame", label: "Frame", key: "f" }, { id: "comment", label: "Comment", key: "c" },
];
export const toolName = (kind: string): string => TOOLS.find((t) => t.id === kind)?.label ?? "Shape";

export interface Point { x: number; y: number }
export interface Box { x0: number; y0: number; x1: number; y1: number }
export type Fields = Record<string, string>;

export const num = (s: string | undefined): number => { const n = Number(s ?? 0); return Number.isFinite(n) ? n : 0; };
const LIMIT = 900_000;
/** A number as the program takes it: at most two digits after the point. */
export const put = (n: number): string => { const r = Math.round(Math.max(-LIMIT, Math.min(LIMIT, n)) * 100) / 100; return String(r === 0 ? 0 : r); };

export const points = (s: string | undefined): Point[] => (s ? s.split(" ") : []).map((p) => { const [x, y] = p.split(","); return { x: num(x), y: num(y) }; });

export function boxOf(f: Fields): Box {
  const [x, y, w, h] = [num(f.x), num(f.y), num(f.w), num(f.h)];
  const b = { x0: Math.min(x, x + w), y0: Math.min(y, y + h), x1: Math.max(x, x + w), y1: Math.max(y, y + h) };
  if (f.kind === "draw") for (const p of points(f.points)) {
    b.x0 = Math.min(b.x0, x + p.x); b.x1 = Math.max(b.x1, x + p.x); b.y0 = Math.min(b.y0, y + p.y); b.y1 = Math.max(b.y1, y + p.y);
  }
  return b;
}
export const join = (bs: readonly Box[]): Box | null => bs.length === 0 ? null : bs.reduce((a, b) => ({ x0: Math.min(a.x0, b.x0), y0: Math.min(a.y0, b.y0), x1: Math.max(a.x1, b.x1), y1: Math.max(a.y1, b.y1) }));

/** The most lines of one text that are drawn; "…" stands for the rest. */
const MAX_LINES = 200;
/**
 * Cuts a text into lines of about `width` pixels: a letter counts as 0.56 of the size, a wide one as the whole size.
 * SECURITY: the text comes from any member. Every letter is measured at most twice, and the lines have a limit (CWE-407, CWE-400).
 */
export function wrap(s: string, width: number, size: number): string[] {
  const wide = (c: string) => ((c.codePointAt(0) ?? 0) >= 0x1100 ? size : 0.56 * size);
  const max = width + 0.01; // sums of 0.56 are not exact
  const out: string[] = [];
  for (const para of s.split("\n")) {
    const r = [...para];
    // The line so far is r[from..to), w wide. It is always one piece of the text, because words keep the space between them.
    let [from, to, w] = [0, 0, 0];
    const line = (end: number) => out.push(r.slice(from, end).join(""));
    for (let i = 0; i <= r.length && out.length <= MAX_LINES; i = to + 1) {
      let [end, word] = [i, 0];
      for (; end < r.length && r[end] !== " "; end++) word += wide(r[end]);
      if (to > from && w + wide(" ") + word <= max) w += wide(" ") + word;
      else {
        if (to > from) line(to);
        [from, w] = [i, word];
      }
      to = end;
      while (w > max && to - from > 1 && out.length <= MAX_LINES) { // one word that is longer than the line
        let [k, part] = [1, wide(r[from])];
        for (; k < to - from - 1 && part + wide(r[from + k]) <= max; k++) part += wide(r[from + k]);
        line(from + k);
        [from, w] = [from + k, w - part];
      }
    }
    line(to);
    if (out.length > MAX_LINES) return [...out.slice(0, MAX_LINES - 1), "…"];
  }
  return out;
}

export interface TextLook { lines: string[]; x: number; y: number; size: number; color: string; anchor: "start" | "middle" }
/** Where and how the text of a shape stands; null without a text. */
export function textLook(f: Fields): TextLook | null {
  if (!f.text) return null;
  const b = boxOf(f);
  const size = f.size && Object.hasOwn(SIZES, f.size) ? SIZES[f.size] : SIZES.m;
  let lines = wrap(f.text, Math.max(b.x1 - b.x0 - 2 * INSET, size), size);
  let [color, x, y, anchor]: [string, number, number, "start" | "middle"] = [COLORS.black, b.x0 + INSET, b.y0 + INSET, "start"];
  if (f.kind === "rect" || f.kind === "ellipse") {
    x = (b.x0 + b.x1) / 2; anchor = "middle"; y = (b.y0 + b.y1) / 2 - (lines.length * size * LINE) / 2;
    if (DARK.includes(f.fill)) color = COLORS.white;
  } else if (f.kind === "text") {
    if (f.stroke !== "none") color = paint(f.stroke, color);
  } else if (f.kind === "frame") {
    lines = lines.slice(0, 1); y = b.y0 - size * LINE - 2; x = b.x0;
  } else if (f.kind !== "note") {
    x = (b.x0 + b.x1) / 2; y = (b.y0 + b.y1) / 2 - size * LINE; anchor = "middle";
  }
  return { lines, x, y, size, color, anchor };
}

/** A colour of a shape: "none", one of the list, or what stands in when nothing was picked. */
export const paint = (name: string | undefined, or: string): string => name === "none" ? "none" : name && Object.hasOwn(COLORS, name) ? COLORS[name] : or;

/** The path of a line, an arrow or a freehand line. */
export function pathOf(f: Fields): string {
  const [x, y] = [num(f.x), num(f.y)];
  if (f.kind === "draw") return points(f.points).map((p, i) => `${i ? "L" : "M"}${put(x + p.x)} ${put(y + p.y)}`).join("");
  const [x2, y2] = [x + num(f.w), y + num(f.h)];
  let d = `M${put(x)} ${put(y)}L${put(x2)} ${put(y2)}`;
  if (f.kind === "arrow") {
    const a = Math.atan2(y2 - y, x2 - x), l = 8 + 2 * num(f.width || "2");
    for (const t of [a + 2.6, a - 2.6]) d += `M${put(x2)} ${put(y2)}L${put(x2 + l * Math.cos(t))} ${put(y2 + l * Math.sin(t))}`;
  }
  return d;
}

/** The size a new shape gets when the person only clicked. */
const START: Record<string, [number, number]> = { rect: [160, 80], ellipse: [160, 80], text: [240, 40], note: [180, 140], line: [160, 0], arrow: [160, 0], frame: [480, 320] };
/** The fields of a new shape that was pulled from `a` to `b`; a small pull is a click. Null when there is nothing to draw. */
export function newShape(kind: Tool, a: Point, b: Point, look: Fields): Fields | null {
  const line = kind === "line" || kind === "arrow";
  const click = Math.hypot(b.x - a.x, b.y - a.y) < 5;
  const [w, h] = click ? START[kind] ?? [0, 0] : [b.x - a.x, b.y - a.y];
  if (!START[kind]) return null;
  const at = line ? { x: a.x, y: a.y, w, h } : { x: Math.min(a.x, a.x + w), y: Math.min(a.y, a.y + h), w: Math.abs(w), h: Math.abs(h) };
  const f: Fields = { kind, x: put(at.x), y: put(at.y), w: put(at.w), h: put(at.h) };
  if (kind === "rect" || kind === "ellipse") Object.assign(f, look);
  if (line) { f.stroke = look.stroke; f.width = look.width; }
  if (kind === "text" || kind === "note") f.size = look.size;
  return f;
}
const MAX_POINTS = 2000;
/** A freehand line from the places of the pointer; places closer than one pixel to the last one are left out. */
export function newLine(ps: readonly Point[], look: Fields): Fields | null {
  const keep: Point[] = [];
  for (const p of ps) { const o = keep.at(-1); if (!o || Math.hypot(p.x - o.x, p.y - o.y) >= 1) keep.push(p); }
  if (keep.length < 2) return null;
  const step = Math.ceil(keep.length / (MAX_POINTS - 1));
  const thin = keep.filter((_, i) => i % step === 0 || i === keep.length - 1);
  const o = thin[0];
  return { kind: "draw", x: put(o.x), y: put(o.y), stroke: look.stroke, width: look.width, points: thin.map((p) => `${put(p.x - o.x)},${put(p.y - o.y)}`).join(" ") };
}

export const moved = (f: Fields, dx: number, dy: number): Fields => ({ x: put(num(f.x) + dx), y: put(num(f.y) + dy) });
/** The new size when the corner at the end is pulled by dx, dy. A freehand line grows with all its points. */
export function resized(f: Fields, dx: number, dy: number): Fields {
  if (f.kind === "line" || f.kind === "arrow") return { w: put(num(f.w) + dx), h: put(num(f.h) + dy) };
  if (f.kind === "draw") {
    const b = boxOf(f), [w, h] = [b.x1 - b.x0, b.y1 - b.y0];
    const [kx, ky] = [w ? Math.max(0.05, (w + dx) / w) : 1, h ? Math.max(0.05, (h + dy) / h) : 1];
    const [x, y] = [num(f.x), num(f.y)];
    return { x: put(b.x0 + (x - b.x0) * kx), y: put(b.y0 + (y - b.y0) * ky), points: points(f.points).map((p) => `${put(p.x * kx)},${put(p.y * ky)}`).join(" ") };
  }
  return { w: put(Math.max(8, num(f.w) + dx)), h: put(Math.max(8, num(f.h) + dy)) };
}

/** The shapes that lie wholly in a box, for a selection with a pulled frame; or in a frame, which moves them with it. */
export const inside = (parts: readonly Part[], b: Box): string[] => parts.filter((p) => {
  if (p.is !== "shape") return false;
  const q = boxOf(p.fields);
  return q.x0 >= b.x0 && q.y0 >= b.y0 && q.x1 <= b.x1 && q.y1 <= b.y1;
}).map((p) => p.id);
/** The selection and, for every selected frame, what lies in it. */
export const withContent = (parts: readonly Part[], sel: readonly string[]): string[] => [...new Set(sel.flatMap((id) => {
  const p = parts.find((x) => x.id === id);
  return p?.fields.kind === "frame" ? [id, ...inside(parts, boxOf(p.fields))] : [id];
}))];

/** One step back: the changes, and for each part that comes back the name it had, because it gets a new one. */
export interface Undo { edits: PageEdit[]; was: string[] }
/** The changes that take `edits` back. `ids` are the names that the program gave to added parts, `parts` the state before. */
export function inverse(parts: readonly Part[], edits: readonly PageEdit[], ids: readonly string[]): Undo {
  const out: PageEdit[] = [];
  const was: string[] = [];
  const place = new Map(parts.map((p, i) => [p.id, i]));
  const back: { at: number; gone: boolean }[] = [];
  edits.forEach((e, i) => {
    if (e.do === "add") { out.unshift({ do: "remove", id: ids[i] }); return; }
    const at = e.do === "title" ? undefined : place.get(e.id);
    if (e.do === "title" || at === undefined) return;
    if (e.do === "remove" || e.do === "move") back.push({ at, gone: e.do === "remove" });
    else if ("fields" in e) out.unshift({ do: "set", id: e.id, fields: Object.fromEntries(Object.keys(e.fields).map((k) => [k, parts[at].fields[k] ?? ""])) });
  });
  while (was.length < out.length) was.push("");
  // Places are restored from the bottom up, so the part below is already where it was; one that was removed is known by its number.
  const again = new Map<string, string>();
  for (const { at, gone } of back.sort((a, b) => a.at - b.at)) {
    const p = parts[at];
    const below = parts[at - 1]?.id ?? "";
    const after = again.get(below) ?? below;
    if (gone) again.set(p.id, `#${out.length}`);
    out.push(gone ? { do: "add", after, is: p.is, fields: p.fields } : { do: "move", id: p.id, after });
    was.push(gone ? p.id : "");
  }
  return { edits: out, was };
}
/** Gives the older steps the new names of parts that came back. */
export const renamed = (steps: readonly Undo[], done: Undo, ids: readonly string[]): Undo[] => {
  const names = new Map(done.was.flatMap((w, i) => (w ? [[w, ids[i]] as const] : [])));
  const n = (id: string) => names.get(id) ?? id;
  return steps.map((s) => ({ ...s, edits: s.edits.map((e) => ({ ...e, ...("id" in e ? { id: n(e.id) } : {}), ...("after" in e ? { after: n(e.after) } : {}) })) }));
};

/** The part of the canvas that is on the screen. */
export interface Look { x: number; y: number; zoom: number }
export const MIN_ZOOM = 0.1;
export const MAX_ZOOM = 4;
/** Zooms by `k` so that the point under the pointer stays where it is. */
export function zoomAt(l: Look, p: Point, k: number): Look {
  const zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, l.zoom * k));
  return { zoom, x: p.x - ((p.x - l.x) * l.zoom) / zoom, y: p.y - ((p.y - l.y) * l.zoom) / zoom };
}
/** The view that shows everything. */
export function fit(parts: readonly Part[], width: number, height: number): Look {
  const b = join(parts.filter((p) => p.is === "shape").map((p) => boxOf(p.fields)));
  if (!b) return { x: 0, y: 0, zoom: 1 };
  const zoom = Math.max(MIN_ZOOM, Math.min(1.5, width / (b.x1 - b.x0 + 80), height / (b.y1 - b.y0 + 100)));
  return { zoom, x: (b.x0 + b.x1) / 2 - width / zoom / 2, y: (b.y0 + b.y1) / 2 - height / zoom / 2 };
}
/** What a shape is called for a screen reader. */
export const shapeName = (f: Fields): string => `${toolName(f.kind)}${f.text ? `: ${f.text.slice(0, 60)}` : ""}`;
