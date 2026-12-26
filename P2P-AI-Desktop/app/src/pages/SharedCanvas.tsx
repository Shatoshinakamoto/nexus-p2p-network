/**
 * pages/SharedCanvas.tsx -- a shared canvas on the page "Shared pages" (plan row DSV-32, docs/features/shared-canvas.md).
 *
 * Purpose: draw boxes, notes, texts, lines, freehand lines and frames together, move and change them, and talk about them in
 * comments. Everything works with the keyboard too: the shapes are in the Tab order, arrow keys move, Delete removes.
 * Trust boundary: shapes and comments come from other members. They are drawn with React's own SVG elements from numbers, colours
 * of a fixed list and text nodes, so nothing of them is ever read as markup (CWE-79), and nothing is loaded. p2phost checks
 * every change again.
 * Dependencies: react, the app's ui components, ipc.ts, canvas.ts, table.ts (one helper).
 */
import { memo, useEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import type * as ipc from "../ipc.ts";
import {
  boxOf, COLORS, fit, inside, inverse, join, LINE, moved, newLine, newShape, num, paint, pathOf, put, renamed, resized, shapeName, SIZES, textLook, toolName, TOOLS,
  withContent, zoomAt, type Box, type Fields, type Look, type Point, type Tool, type Undo,
} from "../canvas.ts";
import { addPart, setFields } from "../table.ts";
import { Badge, Button, cx } from "../components/ui/index.tsx";
import type { Change } from "./SharedTable.tsx";

const NUDGE_SAVE = 400;
const UNDO_STEPS = 100;
const HANDLE = 10;
type Drag =
  | { do: "move"; ids: string[]; from: Point } | { do: "resize"; id: string; from: Point } | { do: "make"; from: Point; line: Point[] }
  | { do: "area"; from: Point; keep: string[] } | { do: "pan"; x: number; y: number; look: Look };

/** One shape, drawn by the same rules as shareddoc/canvas.go. It is worked out again only when its fields change, not when the view moves. */
const Shape = memo(function Shape({ f }: { f: Fields }) {
  const b = boxOf(f);
  const pen = { stroke: paint(f.stroke, COLORS.black), strokeWidth: num(f.width || "2") };
  const rect = { x: b.x0, y: b.y0, width: b.x1 - b.x0, height: b.y1 - b.y0 };
  const t = textLook(f);
  return (
    <>
      {f.kind === "rect" && <rect {...rect} rx={4} fill={paint(f.fill, "none")} {...pen} pointerEvents="all" />}
      {f.kind === "note" && <rect {...rect} rx={2} fill={paint(f.fill, COLORS.sand)} />}
      {f.kind === "frame" && <>
        <rect {...rect} fill={paint(f.fill, "none")} stroke={COLORS.grey} strokeWidth={1} pointerEvents="none" />
        <rect {...rect} fill="none" stroke="transparent" strokeWidth={14} pointerEvents="stroke" />
      </>}
      {f.kind === "text" && <rect {...rect} fill="none" pointerEvents="all" />}
      {f.kind === "ellipse" && <ellipse cx={(b.x0 + b.x1) / 2} cy={(b.y0 + b.y1) / 2} rx={rect.width / 2} ry={rect.height / 2} fill={paint(f.fill, "none")} {...pen} pointerEvents="all" />}
      {(f.kind === "line" || f.kind === "arrow" || f.kind === "draw") && <>
        <path d={pathOf(f)} fill="none" stroke="transparent" strokeWidth={16} pointerEvents="stroke" />
        <path d={pathOf(f)} fill="none" strokeLinecap="round" strokeLinejoin="round" {...pen} />
      </>}
      {t && <text fontSize={t.size} fill={t.color} textAnchor={t.anchor} fontFamily="system-ui, sans-serif">
        {t.lines.map((l, i) => <tspan key={i} x={t.x} y={t.y + (i * LINE + 1) * t.size}>{l}</tspan>)}
      </text>}
    </>
  );
});

function Colours({ label, value, none, pick }: { label: string; value: string | undefined; none?: boolean; pick: (c: string) => void }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1 text-[13px]">
      <span className="mr-1 font-medium">{label}</span>
      {none && <Button className="min-h-7 px-2" aria-pressed={value === "none"} onClick={() => pick("none")}>None</Button>}
      {Object.entries(COLORS).map(([name, c]) => (
        <button key={name} type="button" aria-label={`${label} ${name}`} aria-pressed={value === name} title={name} onClick={() => pick(name)} style={{ background: c }}
          className={cx("size-6 cursor-pointer rounded-full border border-line", value === name && "ring-2 ring-accent ring-offset-1 ring-offset-panel")} />
      ))}
    </div>
  );
}
const has = (kind: string, what: "fill" | "stroke" | "width"): boolean =>
  what === "fill" ? ["rect", "ellipse", "note", "frame"].includes(kind) : ["rect", "ellipse", "line", "arrow", "draw", ...(what === "stroke" ? ["text"] : [])].includes(kind);

export function SharedCanvas({ page, writes, change }: { page: ipc.SharedPage; writes: boolean; change: Change }) {
  const [tool, setTool] = useState<Tool>("select");
  const [sel, setSel] = useState<string[]>([]);
  const [look, setLook] = useState<Look | null>(null);
  const [size, setSize] = useState({ w: 800, h: 520 });
  /** Fields that are changed on the screen and not saved yet. */
  const [ghost, setGhost] = useState<Record<string, Fields>>({});
  const [fresh, setFresh] = useState<Fields | null>(null);
  const [area, setArea] = useState<Box | null>(null);
  const [pen, setPen] = useState<Fields>({ fill: "none", stroke: "black", width: "2", size: "m" });
  const [thread, setThread] = useState("");
  const [steps, setSteps] = useState<Undo[]>([]);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<Drag | null>(null);
  const nudge = useRef<{ timer?: number; save?: () => void }>({});
  const words = useRef<HTMLTextAreaElement>(null);
  const focusText = useRef(false);

  const parts = (page.parts ?? []).map((p) => (ghost[p.id] ? { ...p, fields: { ...p.fields, ...ghost[p.id] } } : p));
  const shapes = parts.filter((p) => p.is === "shape");
  const comments = parts.filter((p) => p.is === "comment");
  const chosen = shapes.filter((p) => sel.includes(p.id));
  const one = chosen.length === 1 ? chosen[0] : null;
  const view = look ?? fit(page.parts ?? [], size.w, size.h);
  const last = parts.at(-1)?.id ?? "";
  const live = useRef({ parts, view, last });
  live.current = { parts, view, last };

  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const ro = new ResizeObserver(() => { const r = el.getBoundingClientRect(); if (r.width === 0) return; setSize({ w: r.width, h: r.height }); setLook((o) => o ?? fit(live.current.parts, r.width, r.height)); });
    ro.observe(el);
    // Not React's onWheel: that one may not stop the page from scrolling.
    const wheel = (e: WheelEvent) => {
      e.preventDefault();
      const v = live.current.view;
      const r = el.getBoundingClientRect();
      const p = { x: v.x + (e.clientX - r.left) / v.zoom, y: v.y + (e.clientY - r.top) / v.zoom };
      setLook(e.ctrlKey || e.metaKey ? zoomAt(v, p, Math.exp(-e.deltaY / 300)) : { ...v, x: v.x + e.deltaX / v.zoom, y: v.y + e.deltaY / v.zoom });
    };
    el.addEventListener("wheel", wheel, { passive: false });
    return () => { ro.disconnect(); el.removeEventListener("wheel", wheel); window.clearTimeout(nudge.current.timer); nudge.current.save?.(); };
  }, []);
  useEffect(() => { if (focusText.current && words.current) { focusText.current = false; words.current.focus(); words.current.select(); } });

  /** Saves changes and remembers how to take them back. */
  const act = (edits: ipc.PageEdit[], then?: (ids: string[]) => void) => {
    let before: ipc.Part[] = [];
    return change((p) => { before = p.parts ?? []; return edits; }, (ids) => { setSteps((s) => [...s, inverse(before, edits, ids)].slice(-UNDO_STEPS)); then?.(ids); });
  };
  const undo = () => {
    const u = steps.at(-1);
    if (!u) return;
    setSteps(steps.slice(0, -1));
    setSel([]);
    if (u.edits.length) void change(() => u.edits, (ids) => setSteps((s) => renamed(s, u, ids)));
  };
  /** Shows `g` at once and saves it. The screen goes back to what is saved when that is done, or when it failed. */
  const commit = (g: Record<string, Fields>) => {
    const edits = Object.entries(g).map(([id, f]) => setFields(id, f));
    if (edits.length) void act(edits).finally(() => setGhost((now) => (now === g ? {} : now)));
  };
  const style = (f: Fields) => {
    setPen((o) => ({ ...o, ...f }));
    const key = Object.keys(f)[0] as "fill" | "stroke" | "width" | "size";
    const g = Object.fromEntries(chosen.filter((p) => key === "size" || has(p.fields.kind, key)).map((p) => [p.id, f]));
    setGhost(g);
    commit(g);
  };
  const remove = () => { if (sel.length) { void act(sel.map((id) => ({ do: "remove", id }))); setSel([]); svg.current?.focus(); } };
  const copy = () => {
    if (!chosen.length) return;
    let after = last;
    const edits = chosen.map((p, i): ipc.PageEdit => { const e = addPart("shape", { ...p.fields, ...moved(p.fields, 20, 20) }, after); after = `#${i}`; return e; });
    void act(edits, setSel);
  };
  const order = (front: boolean) => {
    let after = front ? parts.filter((p) => !sel.includes(p.id)).at(-1)?.id ?? "" : "";
    void act(chosen.map((p) => { const e: ipc.PageEdit = { do: "move", id: p.id, after }; after = p.id; return e; }));
  };

  const at = (e: { clientX: number; clientY: number }): Point => {
    const r = svg.current?.getBoundingClientRect();
    return { x: view.x + (e.clientX - (r?.left ?? 0)) / view.zoom, y: view.y + (e.clientY - (r?.top ?? 0)) / view.zoom };
  };
  const down = (e: PointerEvent<SVGSVGElement>) => {
    const p = at(e);
    const target = e.target as Element;
    const id = target.closest("[data-id]")?.getAttribute("data-id") ?? "";
    if (e.button === 1 || (e.button === 0 && e.altKey) || (e.button === 0 && !writes && !id)) {
      drag.current = { do: "pan", x: e.clientX, y: e.clientY, look: view };
    } else if (e.button !== 0 || target.closest("[data-comment]")) return;
    else if (tool === "comment") {
      const me = page.members.find((m) => m.id === page.me)?.name ?? "";
      void act([addPart("comment", { x: put(p.x), y: put(p.y), name: me, at: String(Math.floor(Date.now() / 1000)) }, last)], (ids) => setThread(ids[0]));
      setTool("select");
      return;
    } else if (tool !== "select") {
      setSel([]);
      drag.current = { do: "make", from: p, line: [p] };
    } else if (writes && target.closest("[data-handle]") && one) {
      drag.current = { do: "resize", id: one.id, from: p };
    } else if (id) {
      const now = e.shiftKey ? (sel.includes(id) ? sel.filter((x) => x !== id) : [...sel, id]) : sel.includes(id) ? sel : [id];
      setSel(now);
      if (writes) drag.current = { do: "move", ids: withContent(parts, now), from: p };
    } else {
      if (!e.shiftKey) setSel([]);
      drag.current = { do: "area", from: p, keep: e.shiftKey ? sel : [] };
    }
    svg.current?.setPointerCapture(e.pointerId);
  };
  /** The unsaved fields that a drag to p makes, from what is saved. */
  const pulled = (d: Drag, p: Point): Record<string, Fields> => {
    const of = (id: string) => page.parts?.find((x) => x.id === id)?.fields;
    if (d.do === "move") return Object.fromEntries(d.ids.flatMap((id) => { const f = of(id); return f ? [[id, moved(f, p.x - d.from.x, p.y - d.from.y)]] : []; }));
    const f = d.do === "resize" ? of(d.id) : undefined;
    return d.do === "resize" && f ? { [d.id]: resized(f, p.x - d.from.x, p.y - d.from.y) } : {};
  };
  const move = (e: PointerEvent<SVGSVGElement>) => {
    const d = drag.current;
    if (!d) return;
    if (d.do === "pan") { setLook({ ...d.look, x: d.look.x - (e.clientX - d.x) / d.look.zoom, y: d.look.y - (e.clientY - d.y) / d.look.zoom }); return; }
    const p = at(e);
    if (d.do === "make") { d.line.push(p); setFresh(tool === "draw" ? newLine(d.line, pen) : newShape(tool, d.from, p, pen)); }
    else if (d.do === "area") setArea(join([{ x0: d.from.x, y0: d.from.y, x1: d.from.x, y1: d.from.y }, { x0: p.x, y0: p.y, x1: p.x, y1: p.y }]));
    else setGhost(pulled(d, p));
  };
  const up = (e: PointerEvent<SVGSVGElement>) => {
    const d = drag.current;
    drag.current = null;
    if (!d || d.do === "pan") return;
    const p = at(e);
    setFresh(null);
    setArea(null);
    if (d.do === "make") {
      const f = tool === "draw" ? newLine([...d.line, p], pen) : newShape(tool, d.from, p, pen);
      if (!f) return;
      if (tool !== "draw") setTool("select");
      focusText.current = false;
      void act([addPart("shape", f, last)], (ids) => { if (tool !== "draw") setSel(ids); focusText.current = tool === "text" || tool === "note"; });
    } else if (d.do === "area") {
      const b = { x0: Math.min(d.from.x, p.x), y0: Math.min(d.from.y, p.y), x1: Math.max(d.from.x, p.x), y1: Math.max(d.from.y, p.y) };
      setSel([...new Set([...d.keep, ...inside(parts, b)])]);
    } else if (Math.hypot(p.x - d.from.x, p.y - d.from.y) * view.zoom < 2) setGhost({}); // a click
    else { const g = pulled(d, p); setGhost(g); commit(g); }
  };
  const key = (e: KeyboardEvent) => {
    const t = e.target as Element;
    if (t.closest("textarea, input, select")) return;
    const id = t.closest("[data-id]")?.getAttribute("data-id");
    const k = e.key.toLowerCase();
    const done = () => e.preventDefault();
    if (e.key === "Escape") { setSel([]); setTool("select"); return; }
    if ((e.key === "Enter" || e.key === " ") && id) { done(); setSel(e.shiftKey ? [...new Set([...sel, id])] : [id]); return; }
    if (!writes) return;
    if ((e.ctrlKey || e.metaKey) && k === "z") { done(); undo(); return; }
    if ((e.ctrlKey || e.metaKey) && k === "d") { done(); copy(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey || !t.closest("svg")) return; // on a button these keys mean the button
    if (e.key === "Delete" || e.key === "Backspace") { done(); remove(); return; }
    const step = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
    if (step && sel.length) {
      done();
      const n = e.shiftKey ? 10 : 1;
      const g = Object.fromEntries(withContent(parts, sel).flatMap((x) => { const q = parts.find((y) => y.id === x); return q ? [[x, moved(q.fields, step[0] * n, step[1] * n)]] : []; }));
      setGhost(g);
      window.clearTimeout(nudge.current.timer);
      nudge.current.save = () => { nudge.current.save = undefined; commit(g); };
      nudge.current.timer = window.setTimeout(() => nudge.current.save?.(), NUDGE_SAVE);
      return;
    }
    const to = TOOLS.find((x) => x.key === k);
    if (to) { done(); setTool(to.id); }
  };

  const about = one ? one.fields : pen;
  const around = join(chosen.map((p) => boxOf(p.fields)));
  const pad = 4 / view.zoom;
  const end = one && (one.fields.kind === "line" || one.fields.kind === "arrow" ? { x: num(one.fields.x) + num(one.fields.w), y: num(one.fields.y) + num(one.fields.h) } : around && { x: around.x1, y: around.y1 });
  const roots = comments.filter((c) => !c.fields.to || !comments.some((x) => x.id === c.fields.to));
  const kinds = new Set(chosen.length ? chosen.map((p) => p.fields.kind) : [tool]);
  const uses = (what: "fill" | "stroke" | "width") => [...kinds].some((x) => has(x, what));
  return (
    <div className="flex flex-col gap-3" onKeyDown={key}>
      <div className="flex flex-wrap items-center gap-1.5">
        {writes && <div role="group" aria-label="Tools" className="flex flex-wrap gap-1">
          {TOOLS.map((x) => <Button key={x.id} aria-pressed={tool === x.id} title={`Key ${x.key.toUpperCase()}`} className={cx(tool === x.id && "border-accent bg-accent-soft text-accent")} onClick={() => setTool(x.id)}>{x.label}</Button>)}
        </div>}
        <span className="flex-1" />
        {writes && <Button disabled={steps.length === 0} onClick={undo}>Undo</Button>}
        <Button aria-label="Zoom out" onClick={() => setLook(zoomAt(view, { x: view.x + size.w / view.zoom / 2, y: view.y + size.h / view.zoom / 2 }, 0.8))}>−</Button>
        <span className="w-12 text-center text-[13px]" aria-live="polite">{Math.round(view.zoom * 100)}%</span>
        <Button aria-label="Zoom in" onClick={() => setLook(zoomAt(view, { x: view.x + size.w / view.zoom / 2, y: view.y + size.h / view.zoom / 2 }, 1.25))}>+</Button>
        <Button onClick={() => setLook(fit(page.parts ?? [], size.w, size.h))}>Show all</Button>
      </div>
      <svg ref={svg} role="group" aria-label="Canvas" tabIndex={0} viewBox={`${view.x} ${view.y} ${size.w / view.zoom} ${size.h / view.zoom}`}
        className={cx("h-[60vh] min-h-96 w-full touch-none select-none rounded-lg border border-line", tool !== "select" && "cursor-crosshair")} style={{ background: "#ffffff" }}
        onPointerDown={down} onPointerMove={move} onPointerUp={up} onPointerCancel={() => { drag.current = null; setGhost({}); setFresh(null); setArea(null); }}
        onDoubleClick={() => { if (one && writes) { words.current?.focus(); words.current?.select(); } }}>
        {shapes.map((p) => <g key={p.id} data-id={p.id} role="button" tabIndex={0} aria-label={shapeName(p.fields)} aria-pressed={sel.includes(p.id)} className={cx(tool === "select" && "cursor-move")}><Shape f={p.fields} /></g>)}
        {fresh && <g opacity={0.7} pointerEvents="none"><Shape f={fresh} /></g>}
        {around && <rect x={around.x0 - pad} y={around.y0 - pad} width={around.x1 - around.x0 + 2 * pad} height={around.y1 - around.y0 + 2 * pad} fill="none" stroke="#2563eb" strokeWidth={1.5 / view.zoom} strokeDasharray={`${4 / view.zoom}`} pointerEvents="none" />}
        {end && writes && <rect data-handle="" aria-hidden x={end.x + pad - HANDLE / 2 / view.zoom} y={end.y + pad - HANDLE / 2 / view.zoom} width={HANDLE / view.zoom} height={HANDLE / view.zoom} fill="#ffffff" stroke="#2563eb" strokeWidth={1.5 / view.zoom} className="cursor-nwse-resize" />}
        {area && <rect x={area.x0} y={area.y0} width={area.x1 - area.x0} height={area.y1 - area.y0} fill="#2563eb" fillOpacity={0.08} stroke="#2563eb" strokeWidth={1 / view.zoom} pointerEvents="none" />}
        {roots.filter((c) => c.fields.done !== "yes").map((c) => (
          <g key={c.id} data-comment="" role="button" tabIndex={0} aria-label={`Comment of ${c.fields.name || "somebody"}`} className="cursor-pointer" transform={`translate(${num(c.fields.x)} ${num(c.fields.y)}) scale(${1 / view.zoom})`}
            onClick={() => setThread(c.id)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.stopPropagation(); setThread(c.id); } }}>
            <path d="M0 0V-14A12 12 0 1 1 12 -2Z" fill={thread === c.id ? "#8250df" : "#0969da"} />
            <text x={12} y={-9} fontSize={12} textAnchor="middle" fill="#ffffff" fontFamily="system-ui, sans-serif">{[...(c.fields.name || "?")][0].toUpperCase()}</text>
          </g>
        ))}
      </svg>
      {writes && (chosen.length > 0 || (tool !== "select" && tool !== "comment")) && (
        <section aria-label="Look of the shape" className="flex flex-col gap-2.5 rounded-lg border border-line bg-bg p-3">
          <div className="flex flex-wrap items-center gap-2 text-[13px]">
            <span className="font-semibold">{one ? toolName(one.fields.kind) : chosen.length ? `${chosen.length} shapes` : `New: ${toolName(tool)}`}</span>
            {chosen.length > 0 && <><Button onClick={() => order(true)}>To the front</Button><Button onClick={() => order(false)}>To the back</Button><Button onClick={copy}>Copy</Button><Button variant="danger" onClick={remove}>Delete</Button></>}
          </div>
          {one && <Words key={one.id} area={words} value={one.fields.text ?? ""} label={one.fields.kind === "frame" ? "Name of the frame" : "Text"} save={(text) => void act([setFields(one.id, { text })])} />}
          {uses("fill") && <Colours label="Fill" none value={about.fill} pick={(fill) => style({ fill })} />}
          {uses("stroke") && <Colours label="Line" none={!kinds.has("line")} value={about.stroke} pick={(stroke) => style({ stroke })} />}
          <div className="flex flex-wrap items-center gap-4 text-[13px]">
            {uses("width") && <div role="group" aria-label="Thickness" className="flex items-center gap-1"><span className="mr-1 font-medium">Thickness</span>{["1", "2", "4", "8"].map((w) => <Button key={w} className="min-h-7 px-2" aria-pressed={(about.width ?? "2") === w} onClick={() => style({ width: w })}>{w}</Button>)}</div>}
            <div role="group" aria-label="Text size" className="flex items-center gap-1"><span className="mr-1 font-medium">Text size</span>{Object.keys(SIZES).map((s) => <Button key={s} className="min-h-7 px-2" aria-pressed={(about.size ?? "m") === s} onClick={() => style({ size: s })}>{s.toUpperCase()}</Button>)}</div>
          </div>
        </section>
      )}
      <Comments page={page} roots={roots} all={comments} writes={writes} act={act} last={last} open={thread} setOpen={setThread} />
      <p className="m-0 text-[13px] text-muted">Turn the wheel to move the canvas, hold Ctrl to zoom. With the keyboard: Tab goes through the shapes, Enter selects, arrow keys move, Delete removes, Ctrl+Z takes back.</p>
    </div>
  );
}

function Words({ area, value, label, save }: { area: React.RefObject<HTMLTextAreaElement | null>; value: string; label: string; save: (t: string) => void }) {
  const [t, setT] = useState(value);
  useEffect(() => setT(value), [value]);
  return (
    <label className="flex flex-col gap-1 text-[13px] font-medium">{label}
      <textarea ref={area} rows={2} maxLength={5000} value={t} onChange={(e) => setT(e.target.value)} onBlur={() => { if (t !== value) save(t); }} onKeyDown={(e) => { if (e.key === "Escape") e.currentTarget.blur(); }}
        className="box-border w-full rounded-lg border border-line bg-panel px-2.5 py-2 text-[13px] font-normal text-fg" />
    </label>
  );
}

function Comments({ page, roots, all, writes, act, last, open, setOpen }: {
  page: ipc.SharedPage; roots: ipc.Part[]; all: ipc.Part[]; writes: boolean; act: (e: ipc.PageEdit[], then?: (ids: string[]) => void) => Promise<void>; last: string; open: string; setOpen: (id: string) => void;
}) {
  const [text, setText] = useState("");
  const [old, setOld] = useState(false);
  const root = roots.find((c) => c.id === open);
  useEffect(() => setText(""), [open]);
  if (roots.length === 0) return null;
  const say = (c: ipc.Part) => (
    <p key={c.id} className="m-0 whitespace-pre-wrap break-words"><b>{c.fields.name || "Somebody"}</b>{c.fields.at && <span className="text-muted"> {new Date(num(c.fields.at) * 1000).toLocaleString()}</span>}<br />{c.fields.text || <span className="text-muted">No text yet.</span>}</p>
  );
  const send = () => {
    if (!root || !text.trim()) return;
    const me = page.members.find((m) => m.id === page.me)?.name ?? "";
    const first = !root.fields.text && !all.some((c) => c.fields.to === root.id);
    void act([first ? setFields(root.id, { text: text.trim() }) : addPart("comment", { to: root.id, text: text.trim(), name: me, at: String(Math.floor(Date.now() / 1000)) }, last)], () => setText(""));
  };
  const listed = roots.filter((c) => old || c.fields.done !== "yes" || c.id === open);
  const solved = roots.filter((c) => c.fields.done === "yes").length;
  return (
    <section aria-label="Comments" className="flex flex-col gap-2 rounded-lg border border-line bg-bg p-3 text-[13px]">
      <div className="flex flex-wrap items-center gap-2"><h3 className="m-0 text-[13px] font-semibold">Comments</h3>
        {solved > 0 && <Button className="min-h-7 px-2" aria-pressed={old} onClick={() => setOld(!old)}>{old ? "Hide solved" : `Show ${solved} solved`}</Button>}</div>
      {listed.map((c) => (
        <div key={c.id} className={cx("flex flex-col gap-2 rounded-lg border border-line bg-panel p-2.5", c.id === open && "border-accent")}>
          {say(c)}
          {all.filter((r) => r.fields.to === c.id).map((r) => <div key={r.id} className="border-l-2 border-line pl-3">{say(r)}</div>)}
          {c.id === open && writes && <textarea rows={2} autoFocus maxLength={2000} aria-label="Your comment" value={text} onChange={(e) => setText(e.target.value)} className="box-border w-full rounded-lg border border-line bg-panel px-2.5 py-2 text-[13px] text-fg" />}
          <div className="flex flex-wrap items-center gap-2">
            {c.id === open && writes && <Button variant="primary" disabled={!text.trim()} onClick={send}>Send comment</Button>}
            {c.id !== open && <Button onClick={() => setOpen(c.id)}>{writes ? "Answer" : "Open"}</Button>}
            {writes && <Button onClick={() => void act([setFields(c.id, { done: c.fields.done === "yes" ? "" : "yes" })], () => setOpen(""))}>{c.fields.done === "yes" ? "Open again" : "Solved"}</Button>}
            {writes && <Button variant="danger" onClick={() => void act([c, ...all.filter((r) => r.fields.to === c.id)].map((x): ipc.PageEdit => ({ do: "remove", id: x.id })), () => setOpen(""))}>Delete comment</Button>}
            {c.fields.done === "yes" && <Badge tone="ok">Solved</Badge>}
          </div>
        </div>
      ))}
    </section>
  );
}
