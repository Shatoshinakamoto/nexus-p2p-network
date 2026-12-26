/**
 * shared-canvas.test.ts -- the pure logic of a shared canvas (src/canvas.ts). The file canvas-text.json is the same one that the
 * Go tests of shareddoc read, so the screen and the exported picture break lines at the same places and use the same colours.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { PageEdit, Part } from "../src/ipc.ts";
import {
  boxOf, COLORS, fit, inside, inverse, moved, newLine, newShape, paint, pathOf, put, renamed, resized, shapeName, SIZES, textLook, withContent, wrap, zoomAt,
} from "../src/canvas.ts";

const both = JSON.parse(readFileSync(new URL("../../../P2P-AI-Nodes/Go/internal/shareddoc/testdata/canvas-text.json", import.meta.url), "utf8")) as {
  colors: Record<string, string>; sizes: Record<string, number>; wrap: { text: string; width: number; size: number; lines: string[] }[];
};
const look = { fill: "none", stroke: "blue", width: "4", size: "l" };
const shape = (id: string, f: Record<string, string>): Part => ({ id, is: "shape", fields: { kind: "rect", x: "0", y: "0", w: "10", h: "10", ...f } });

test("colours, sizes and lines of text are those of the exported picture", () => {
  assert.deepEqual({ ...COLORS }, both.colors);
  assert.deepEqual({ ...SIZES }, both.sizes);
  for (const w of both.wrap) assert.deepEqual(wrap(w.text, w.width, w.size), w.lines, w.text);
});

// SECURITY: one member's text must not freeze the window of the others (CWE-407); 100 times the most letters of a shape.
test("a hostile text is cut into lines quickly", () => {
  const at = performance.now();
  for (const s of ["x", "x ", " ", "\n"]) for (const width of [14, 1e6]) assert.ok(wrap(s.repeat(500_000), width, 14).length <= 200);
  assert.ok(performance.now() - at < 5000);
});

test("numbers have the form that the program takes", () => {
  assert.deepEqual([put(1), put(-0.001), put(1e9), put(12.345), put(1e-7)], ["1", "0", "900000", "12.35", "0"]);
  for (const n of [0.1 + 0.2, -3.14159, 1e21, -5e-9]) assert.match(put(n), /^-?[0-9]{1,6}(\.[0-9]{1,2})?$/);
});

test("new shapes: pulled in any direction, or one click", () => {
  assert.deepEqual(newShape("rect", { x: 50, y: 40 }, { x: 10, y: 10 }, look), { kind: "rect", x: "10", y: "10", w: "40", h: "30", ...look });
  assert.deepEqual(newShape("arrow", { x: 50, y: 40 }, { x: 10, y: 10 }, look), { kind: "arrow", x: "50", y: "40", w: "-40", h: "-30", stroke: "blue", width: "4" });
  assert.equal(newShape("note", { x: 5, y: 5 }, { x: 6, y: 5 }, look)?.w, "180");
  assert.equal(newShape("select", { x: 0, y: 0 }, { x: 90, y: 90 }, look), null);
  assert.equal(newLine([{ x: 1, y: 1 }, { x: 1.2, y: 1 }], look), null, "a dot is no line");
  const long = newLine(Array.from({ length: 9000 }, (_, i) => ({ x: 2 * i, y: 5 })), look);
  const ps = long?.points.split(" ") ?? [];
  assert.ok(ps.length <= 2000 && ps[0] === "0,0" && ps.at(-1) === "17998,0", String(ps.length));
});

test("boxes, moving and pulling at the corner", () => {
  const draw = { kind: "draw", x: "10", y: "10", points: "0,0 -5,20 30,5" };
  assert.deepEqual(boxOf(draw), { x0: 5, y0: 10, x1: 40, y1: 30 });
  assert.deepEqual(moved(draw, 1, -1), { x: "11", y: "9" });
  assert.deepEqual(boxOf({ ...draw, ...resized(draw, 35, 20) }), { x0: 5, y0: 10, x1: 75, y1: 50 });
  assert.deepEqual(resized({ kind: "rect", w: "20", h: "20" }, -100, 5), { w: "8", h: "25" }, "a box does not turn inside out");
  assert.deepEqual(resized({ kind: "line", w: "20", h: "0" }, -50, 0), { w: "-30", h: "0" });
  assert.equal(pathOf({ kind: "line", x: "0", y: "0", w: "5", h: "5" }), "M0 0L5 5");
  assert.equal(pathOf({ kind: "arrow", x: "0", y: "0", w: "50", h: "0" }).split("M").length, 4);
});

test("a frame takes along what lies in it", () => {
  const parts = [shape("f", { kind: "frame", w: "100", h: "100" }), shape("in", { x: "20", y: "20" }), shape("out", { x: "95" }), { id: "c", is: "comment", fields: { x: "5", y: "5" } }];
  assert.deepEqual(withContent(parts, ["f"]), ["f", "in"]);
  assert.deepEqual(withContent(parts, ["in"]), ["in"]);
  assert.deepEqual(inside(parts, { x0: 0, y0: 0, x1: 200, y1: 200 }), ["f", "in", "out"]);
});

/** Applies changes as the program does, for the test of undo. */
function apply(parts: Part[], edits: PageEdit[], n: { id: number }): [Part[], string[]] {
  const out = structuredClone(parts);
  const ids: string[] = [];
  const put = (p: Part, after: string) => { const a = after.startsWith("#") ? ids[Number(after.slice(1))] : after; const i = a ? out.findIndex((x) => x.id === a) : -1; assert.ok(!a || i >= 0, `no ${a}`); out.splice(i + 1, 0, p); };
  for (const e of edits) {
    if (e.do === "add" && "is" in e) { const id = `n${++n.id}`; put({ id, is: e.is, fields: e.fields }, e.after); ids.push(id); continue; }
    ids.push("id" in e ? e.id : "");
    const i = out.findIndex((x) => "id" in e && x.id === e.id);
    if (e.do === "remove") out.splice(i, 1);
    else if (e.do === "move") { const [p] = out.splice(i, 1); put(p, e.after); }
    else if (e.do === "set" && "fields" in e) out[i].fields = { ...out[i].fields, ...e.fields };
  }
  return [out, ids];
}
const text = (parts: Part[]) => parts.map((p) => p.fields.text + (p.fields.x === "0" ? "" : p.fields.x)).join("");

test("undo brings back order, fields and removed shapes, step after step", () => {
  const n = { id: 0 };
  let parts = ["a", "b", "c", "d"].map((x) => shape(x, { text: x }));
  const seen = [text(parts)];
  let steps: ReturnType<typeof inverse>[] = [];
  for (const edits of [
    [{ do: "move", id: "a", after: "d" }, { do: "move", id: "b", after: "a" }], [{ do: "set", id: "b", fields: { x: "7", fill: "red" } }],
    [{ do: "remove", id: "c" }, { do: "remove", id: "d" }], [{ do: "add", after: "", is: "shape", fields: { text: "e", x: "0" } }], [{ do: "remove", id: "a" }],
  ] as PageEdit[][]) {
    const [next, ids] = apply(parts, edits, n);
    steps.push(inverse(parts, edits, ids));
    parts = next;
    seen.push(text(parts));
  }
  assert.deepEqual(seen, ["abcd", "cdab", "cdab7", "ab7", "eab7", "eb7"]);
  for (seen.pop(); steps.length; seen.pop()) {
    const u = steps.at(-1)!;
    const [next, ids] = apply(parts, u.edits, n);
    steps = renamed(steps.slice(0, -1), u, ids);
    parts = next;
    assert.equal(text(parts), seen.at(-1));
  }
  assert.equal(parts.find((p) => p.fields.text === "b")?.fields.fill, "");
});

test("zoom keeps the point under the pointer; show all fits", () => {
  const p = { x: 30, y: 40 };
  const l = zoomAt({ x: 0, y: 0, zoom: 1 }, p, 2);
  assert.deepEqual([(p.x - l.x) * l.zoom, (p.y - l.y) * l.zoom, l.zoom], [30, 40, 2]);
  assert.equal(zoomAt(l, p, 1e9).zoom, 4);
  const f = fit([shape("a", { w: "4000", h: "100" })], 800, 500);
  assert.ok(f.zoom < 0.2 && f.x < 0 && f.x + 800 / f.zoom > 4000);
  assert.deepEqual(fit([], 800, 500), { x: 0, y: 0, zoom: 1 });
});

test("hostile fields do no harm", () => {
  const bad = { kind: "rect", x: "NaN", y: "1e999", w: "x", h: "", fill: "url(#x)", text: "<script>" };
  assert.deepEqual(boxOf(bad), { x0: 0, y0: 0, x1: 0, y1: 0 });
  assert.equal(paint("url(#x)", COLORS.black), COLORS.black);
  assert.equal(paint("constructor", "none"), "none");
  assert.equal(textLook({ ...bad, size: "toString" })?.size, 18);
  assert.deepEqual(textLook(bad)?.lines.join(""), "<script>");
  assert.equal(shapeName({ kind: "??" }), "Shape");
});
