/**
 * usage.ts -- the Usage page's pure logic (B4 of the tool-triage plan, 2026-12-12; docs/features/usage-page.md).
 *
 * Purpose: lays out a year of daily totals as a calendar heatmap (one column per week, one row per weekday, UTC),
 * turns tokens into four colour levels by quartiles of the active days, labels the months, and works out the
 * shares the page prints ("saved 25% of the prompt tokens"). No DOM and no React, so it runs under `node --test`.
 * Trust boundary: the numbers come from the gateway through Rust, which already dropped negatives and non-finite
 * values; they are checked again here (a damaged value becomes 0) because the layout divides by them (CWE-20,
 * CWE-369). Nothing here builds HTML; the page renders every value as React text (CWE-79).
 * Dependencies: none.
 */

/** One UTC day of gateway-wide use, as ipc.ts receives it. */
export interface Day { start: number; tokens: number; requests: number }

/** One heatmap cell: column (week) and row (0 = Sunday ... 6 = Saturday, UTC), the day, and its colour level 0..4. */
export interface Cell { col: number; row: number; day: Day; level: 0 | 1 | 2 | 3 | 4 }

/** A month name over the first column in which that month starts. */
export interface MonthLabel { col: number; label: string }

export interface Heat { cells: Cell[]; cols: number; months: MonthLabel[]; activeDays: number; total: number; max: number }

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** A finite, non-negative number, else 0. */
export function safe(n: number): number {
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/** The UTC date of a Unix day start as YYYY-MM-DD (the gateway counts whole UTC days). */
export function utcDate(unix: number): string {
  if (!Number.isFinite(unix) || unix <= 0) return "-";
  return new Date(unix * 1000).toISOString().slice(0, 10);
}

/**
 * The three token counts that split active days into four levels: the 25th, 50th and 75th percentile of the days
 * that used any tokens. Days with no tokens are level 0. Quartiles (not a fixed scale) keep a quiet gateway's year
 * readable and stop one busy day from flattening the rest.
 */
export function thresholds(values: number[]): [number, number, number] {
  const v = values.map(safe).filter((x) => x > 0).sort((a, b) => a - b);
  if (v.length === 0) return [0, 0, 0];
  const q = (p: number) => v[Math.min(v.length - 1, Math.floor(p * (v.length - 1)))];
  return [q(0.25), q(0.5), q(0.75)];
}

/** The colour level of a day's tokens: 0 for none, else 1..4 by the thresholds. */
export function level(tokens: number, t: [number, number, number]): 0 | 1 | 2 | 3 | 4 {
  const x = safe(tokens);
  if (x === 0) return 0;
  if (x <= t[0]) return 1;
  if (x <= t[1]) return 2;
  if (x <= t[2]) return 3;
  return 4;
}

/**
 * Lays the days (oldest first, whole UTC days) out as a calendar: the first column is the week of the first day,
 * rows are UTC weekdays. Days out of order or not on a day boundary are dropped, so a damaged answer cannot put two
 * cells in one place. At most 54 columns (a year spans 53 weeks, plus one partial).
 */
export function heatmap(days: Day[]): Heat {
  const clean: Day[] = [];
  let last = -Infinity;
  for (const d of days) {
    if (!Number.isFinite(d.start) || d.start <= last || d.start % 86400 !== 0) continue;
    clean.push({ start: d.start, tokens: safe(d.tokens), requests: safe(d.requests) });
    last = d.start;
  }
  const t = thresholds(clean.map((d) => d.tokens));
  if (clean.length === 0) return { cells: [], cols: 0, months: [], activeDays: 0, total: 0, max: 0 };
  const firstDow = new Date(clean[0].start * 1000).getUTCDay();
  const weekStart = clean[0].start - firstDow * 86400; // the Sunday that starts the first column
  const cells: Cell[] = [];
  const months: MonthLabel[] = [];
  let lastMonth = -1;
  for (const d of clean) {
    const col = Math.floor((d.start - weekStart) / (7 * 86400));
    if (col > 53) break; // SECURITY: bounds the drawing whatever the answer holds (CWE-400)
    const date = new Date(d.start * 1000);
    const m = date.getUTCMonth();
    if (m !== lastMonth) {
      // A month's label sits over the first column it reaches; skip it when the previous label is in the same or
      // the next column, so two names never overlap.
      if (!months.length || col - months[months.length - 1].col >= 2) months.push({ col, label: MONTHS[m] });
      lastMonth = m;
    }
    cells.push({ col, row: date.getUTCDay(), day: d, level: level(d.tokens, t) });
  }
  const cols = cells.length ? cells[cells.length - 1].col + 1 : 0;
  return {
    cells, cols, months,
    activeDays: cells.filter((c) => c.day.tokens > 0).length,
    total: cells.reduce((a, c) => a + c.day.tokens, 0),
    max: cells.reduce((a, c) => Math.max(a, c.day.tokens), 0),
  };
}

/** part as a whole percent of whole ("-" when whole is 0), never above 100. */
export function percent(part: number, whole: number): string {
  const w = safe(whole);
  if (w === 0) return "-";
  return `${Math.min(100, Math.round((safe(part) / w) * 100))}%`;
}

/** Each month's tokens, for the screen-reader table (the heatmap's 365 cells are summed per UTC month). */
export function byMonth(days: Day[]): { month: string; tokens: number; requests: number; activeDays: number }[] {
  const out = new Map<string, { month: string; tokens: number; requests: number; activeDays: number }>();
  for (const d of days) {
    const key = utcDate(d.start).slice(0, 7);
    if (key === "-") continue;
    const r = out.get(key) ?? { month: key, tokens: 0, requests: 0, activeDays: 0 };
    r.tokens += safe(d.tokens);
    r.requests += safe(d.requests);
    if (safe(d.tokens) > 0) r.activeDays++;
    out.set(key, r);
  }
  return [...out.values()];
}
