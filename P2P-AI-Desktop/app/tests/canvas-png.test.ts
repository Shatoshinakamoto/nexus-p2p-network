/** The PNG picture of a canvas: its area, its size limits, and that member text is only ever drawn as letters (DSV-35). */
import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_PIXELS, MAX_SIDE, area, draw, pixels } from "../src/canvasPng.ts";
import type { Ink } from "../src/canvasPng.ts";

const shape = (id: string, fields: Record<string, string>) => ({ id, is: "shape", fields });
const parts = [
  shape("f", { kind: "frame", x: "0", y: "0", w: "200", h: "100", text: "One" }),
  shape("r", { kind: "rect", x: "10", y: "10", w: "80", h: "40", text: "<img src=x onerror=alert(1)>" }),
  { id: "c", is: "comment", fields: { x: "900", y: "900", text: "not in the picture" } },
];

test("the area leaves out comments and is the frame when one is picked", () => {
  assert.deepEqual(area(parts, ""), { x0: -24, y0: -72, x1: 224, y1: 124 });
  assert.deepEqual(area(parts, "f"), { x0: 0, y0: 0, x1: 200, y1: 100 });
  assert.equal(area(parts, "r"), null);
  assert.deepEqual(area([], ""), { x0: 0, y0: 0, x1: 400, y1: 300 });
});

test("a huge canvas still gives a picture within the limits", () => {
  assert.deepEqual(pixels({ x0: 0, y0: 0, x1: 100, y1: 50 }), { width: 200, height: 100, scale: 2 });
  for (const b of [{ x0: -900000, y0: 0, x1: 900000, y1: 10 }, { x0: 0, y0: 0, x1: 900000, y1: 900000 }]) {
    const p = pixels(b);
    assert.ok(p.width <= MAX_SIDE && p.height <= MAX_SIDE && p.width * p.height <= MAX_PIXELS);
  }
});

test("member text reaches the picture only through fillText", () => {
  const calls: string[] = [];
  const ink = new Proxy({}, { get: (_, name) => (...args: unknown[]) => { calls.push(`${String(name)} ${args.join("|")}`); }, set: () => true }) as Ink;
  draw(ink, parts, "", area(parts, "")!, 2, () => ({}) as Path2D);
  const written = calls.filter((c) => c.includes("img"));
  assert.ok(written.length > 0 && written.every((c) => c.startsWith("fillText ")));
  assert.ok(!calls.some((c) => c.includes("not in the picture")));
});
