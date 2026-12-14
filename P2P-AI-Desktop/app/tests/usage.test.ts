/**
 * usage.test.ts -- unit tests for usage.ts, the Usage page's pure logic (B4, 2026-12-12).
 *
 * Purpose: pins the calendar layout (UTC weeks and weekdays, month labels that never overlap), the quartile colour
 * levels, the share text and the per-month table. Runs under `node --test` with no browser.
 * Security exercised: damaged numbers (negative, NaN, infinite) become 0 instead of breaking the layout or a division
 * (CWE-20, CWE-369); out-of-order or part-day rows are dropped so two cells never share a place; the drawing is
 * bounded to 54 week columns whatever the answer holds (CWE-400).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { byMonth, heatmap, level, percent, safe, thresholds, utcDate, type Day } from "../src/usage.ts";
import { pagesFor } from "../src/view.ts";

const DAY = 86400;
// 2026-01-04 00:00 UTC is a Sunday.
const SUN = Date.UTC(2026, 0, 4) / 1000;
const days = (n: number, from = SUN, tokens = (i: number) => i): Day[] =>
  Array.from({ length: n }, (_, i) => ({ start: from + i * DAY, tokens: tokens(i), requests: 1 }));

test("safe numbers: negatives, NaN and infinity become 0", () => {
  for (const bad of [-1, NaN, Infinity, -Infinity]) assert.equal(safe(bad), 0);
  assert.equal(safe(5), 5);
});

test("levels split active days by quartiles; days with no tokens are level 0", () => {
  const t = thresholds([0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
  assert.deepEqual(t, [2, 4, 6]);
  assert.equal(level(0, t), 0);
  assert.equal(level(1, t), 1);
  assert.equal(level(4, t), 2);
  assert.equal(level(6, t), 3);
  assert.equal(level(100, t), 4);
  assert.equal(level(NaN, t), 0);
  assert.deepEqual(thresholds([0, -3, NaN]), [0, 0, 0], "no active day");
  assert.equal(level(1, [0, 0, 0]), 4, "one active day is the top level");
});

test("the calendar puts each UTC day in its week column and weekday row", () => {
  const h = heatmap(days(15)); // Sunday 4 Jan .. Sunday 18 Jan
  assert.equal(h.cols, 3);
  assert.deepEqual([h.cells[0].col, h.cells[0].row], [0, 0], "Sunday starts column 0");
  assert.deepEqual([h.cells[6].col, h.cells[6].row], [0, 6], "Saturday ends it");
  assert.deepEqual([h.cells[7].col, h.cells[7].row], [1, 0], "next Sunday, next column");
  assert.equal(h.activeDays, 14, "day 0 has no tokens");
  assert.equal(h.total, (14 * 15) / 2);
  assert.equal(h.max, 14);
  // A first day mid-week sits in its own row of column 0.
  const mid = heatmap(days(3, SUN + 3 * DAY));
  assert.deepEqual([mid.cells[0].col, mid.cells[0].row], [0, 3]);
});

test("a full year fits in at most 54 columns and month labels never sit in adjacent columns", () => {
  for (let shift = 0; shift < 7; shift++) {
    const h = heatmap(days(366, SUN + shift * DAY, (i) => (i % 3) * 10));
    assert.equal(h.cells.length, 366, `shift ${shift}`);
    assert.ok(h.cols <= 54, `shift ${shift}: ${h.cols} columns`);
    for (let i = 1; i < h.months.length; i++) assert.ok(h.months[i].col - h.months[i - 1].col >= 2, "labels overlap");
  }
  const h = heatmap(days(366, SUN));
  assert.equal(h.months[0].label, "Jan");
  assert.ok(h.months.some((m) => m.label === "Dec"));
});

test("rows out of order, repeated, or not on a day boundary are dropped", () => {
  const rows: Day[] = [
    { start: SUN, tokens: 1, requests: 1 },
    { start: SUN, tokens: 9, requests: 1 }, // repeated
    { start: SUN - DAY, tokens: 9, requests: 1 }, // out of order
    { start: SUN + DAY + 5, tokens: 9, requests: 1 }, // not a day start
    { start: NaN, tokens: 9, requests: 1 },
    { start: SUN + 2 * DAY, tokens: -4, requests: Infinity }, // kept, numbers cleaned
  ];
  const h = heatmap(rows);
  assert.equal(h.cells.length, 2);
  assert.deepEqual(h.cells[1].day, { start: SUN + 2 * DAY, tokens: 0, requests: 0 });
  assert.deepEqual(heatmap([]), { cells: [], cols: 0, months: [], activeDays: 0, total: 0, max: 0 });
});

test("the drawing stops at 54 columns even for a longer answer", () => {
  const h = heatmap(days(800));
  assert.ok(h.cols <= 54 && h.cells.length < 800);
});

test("shares and dates", () => {
  assert.equal(percent(25, 100), "25%");
  assert.equal(percent(5, 0), "-");
  assert.equal(percent(500, 100), "100%", "never above 100");
  assert.equal(percent(NaN, 100), "0%");
  assert.equal(utcDate(SUN), "2026-01-04");
  assert.equal(utcDate(0), "-");
  assert.equal(utcDate(NaN), "-");
});

test("the per-month table sums tokens, requests and active days by UTC month", () => {
  const m = byMonth(days(40, Date.UTC(2026, 0, 20) / 1000, (i) => (i < 5 ? 0 : 2)));
  assert.deepEqual(m.map((r) => r.month), ["2026-01", "2026-02"]);
  assert.equal(m[0].requests, 12);
  assert.equal(m[0].activeDays, 7, "20-24 Jan used nothing");
  assert.equal(m[0].tokens, 14);
  assert.equal(m[1].tokens, 56);
});

test("the Usage page is a built gateway page, hidden from a node-only computer", () => {
  assert.ok(!pagesFor("node").some((p) => p.id === "usage"));
  for (const role of ["both", "gateway"] as const) {
    const p = pagesFor(role).find((x) => x.id === "usage");
    assert.ok(p && p.built && p.gatewayOnly && !p.bottom, role);
  }
});
