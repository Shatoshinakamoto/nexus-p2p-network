/**
 * canvasPng.ts -- draws a shared canvas into a picture of pixels for "Save as PNG" (plan row DSV-35).
 *
 * Purpose: the same look as the SVG picture the program writes (shareddoc/canvas.go), drawn with the 2D drawing calls of the
 * webview. Nothing is loaded from a URL, so the app's Content-Security-Policy stays as it is (CWE-79).
 * Inputs / trust boundary: shapes from other members, UNTRUSTED. Every value is a number, a colour of the closed list, or
 * text that fillText draws as letters and nothing else. Output: drawing calls on the given context.
 * Security controls: CWE-400 / CWE-789 the picture has at most MAX_SIDE pixels on a side and MAX_PIXELS in all.
 * Dependencies: canvas.ts only.
 */
import { COLORS, LINE, boxOf, join, num, paint, pathOf, textLook } from "./canvas.ts";
import type { Box, Fields } from "./canvas.ts";
import type { Part } from "./ipc.ts";

export const MAX_SIDE = 8192;
export const MAX_PIXELS = 16_000_000;
const EDGE = 24;

/** The area of the picture in canvas units: everything, or one frame. Null when the named frame is not there. */
export function area(parts: readonly Part[], frame: string): Box | null {
  const shapes = parts.filter((p) => p.is === "shape");
  if (frame) {
    const f = shapes.find((p) => p.id === frame && p.fields.kind === "frame");
    return f ? boxOf(f.fields) : null;
  }
  const b = join(shapes.map((p) => {
    const q = boxOf(p.fields);
    // The name of a frame stands above it.
    const top = p.fields.kind === "frame" && p.fields.text ? 3 * EDGE : EDGE;
    return { x0: q.x0 - EDGE, y0: q.y0 - top, x1: q.x1 + EDGE, y1: q.y1 + EDGE };
  }));
  return b ?? { x0: 0, y0: 0, x1: 400, y1: 300 };
}

/** Pixels of the picture and pixels for one canvas unit: twice the size, less when that would pass the limits. */
export function pixels(b: Box): { width: number; height: number; scale: number } {
  const [w, h] = [Math.max(b.x1 - b.x0, 1), Math.max(b.y1 - b.y0, 1)];
  const scale = Math.min(2, MAX_SIDE / w, MAX_SIDE / h, Math.sqrt(MAX_PIXELS / (w * h)));
  return { width: Math.max(1, Math.floor(w * scale)), height: Math.max(1, Math.floor(h * scale)), scale };
}

/** What the drawing needs of a 2D context, so tests can record the calls. */
export type Ink = Pick<CanvasRenderingContext2D,
  "setTransform" | "fillRect" | "strokeRect" | "beginPath" | "roundRect" | "ellipse" | "fill" | "stroke" | "fillText"
  | "fillStyle" | "strokeStyle" | "lineWidth" | "lineCap" | "lineJoin" | "font" | "textAlign" | "textBaseline">;

function shape(c: Ink, f: Fields, path: (d: string) => Path2D): void {
  const b = boxOf(f);
  const [w, h] = [b.x1 - b.x0, b.y1 - b.y0];
  const fillWith = (color: string) => { if (color !== "none") { c.fillStyle = color; c.fill(); } };
  const pen = paint(f.stroke, COLORS.black);
  c.lineWidth = num(f.width || "2");
  c.lineCap = "round";
  c.lineJoin = "round";
  c.strokeStyle = pen;
  const outline = () => { if (pen !== "none") c.stroke(); };
  switch (f.kind) {
    case "rect":
      c.beginPath(); c.roundRect(b.x0, b.y0, w, h, 4); fillWith(paint(f.fill, "none")); outline(); break;
    case "note":
      c.beginPath(); c.roundRect(b.x0, b.y0, w, h, 2); fillWith(paint(f.fill, COLORS.sand)); break;
    case "ellipse":
      c.beginPath(); c.ellipse((b.x0 + b.x1) / 2, (b.y0 + b.y1) / 2, w / 2, h / 2, 0, 0, 2 * Math.PI); fillWith(paint(f.fill, "none")); outline(); break;
    case "frame": {
      const color = paint(f.fill, "none");
      if (color !== "none") { c.fillStyle = color; c.fillRect(b.x0, b.y0, w, h); }
      c.strokeStyle = COLORS.grey; c.lineWidth = 1; c.strokeRect(b.x0, b.y0, w, h);
      break;
    }
    case "line":
    case "arrow":
      if (pen !== "none") c.stroke(path(pathOf(f)));
      break;
    case "draw":
      if (f.points && pen !== "none") c.stroke(path(pathOf(f)));
      break;
  }
}

/** Draws the shapes of `parts` that lie in `b` onto a white ground. Comments are not part of the picture. */
export function draw(c: Ink, parts: readonly Part[], frame: string, b: Box, scale: number, path: (d: string) => Path2D): void {
  c.setTransform(scale, 0, 0, scale, -b.x0 * scale, -b.y0 * scale);
  c.fillStyle = "#ffffff";
  c.fillRect(b.x0, b.y0, b.x1 - b.x0, b.y1 - b.y0);
  for (const p of parts) {
    if (p.is !== "shape" || p.id === frame) continue;
    shape(c, p.fields, path);
    const t = textLook(p.fields);
    if (!t) continue;
    c.font = `${t.size}px system-ui, sans-serif`;
    c.fillStyle = t.color;
    c.textAlign = t.anchor === "middle" ? "center" : "left";
    c.textBaseline = "alphabetic";
    t.lines.forEach((line, i) => c.fillText(line, t.x, t.y + (i * LINE + 1) * t.size));
  }
}

/** The PNG file of the canvas as base64 text, or null when there is no such frame or the webview cannot make it. */
export function toPng(parts: readonly Part[], frame: string): string | null {
  const b = area(parts, frame);
  if (!b) return null;
  const size = pixels(b);
  const el = document.createElement("canvas");
  el.width = size.width;
  el.height = size.height;
  const c = el.getContext("2d");
  if (!c) return null;
  draw(c, parts, frame, b, size.scale, (d) => new Path2D(d));
  const url = el.toDataURL("image/png");
  return url.startsWith("data:image/png;base64,") ? url.slice("data:image/png;base64,".length) : null;
}
