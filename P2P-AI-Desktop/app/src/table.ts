/**
 * table.ts -- the pure logic of a shared table (no DOM, no React), run under `node --test` (plan row DSV-31,
 * docs/features/shared-tables.md).
 *
 * Purpose: columns, views, filters, the columns of a board and the days of a calendar, made from the parts that `p2phost page`
 * prints; and what a click means as changes. Which rows a view shows, and in which order, is worked out by the program.
 * Trust boundary: names and cells that other members, or anybody who filled in a form, wrote. Nothing here builds HTML; the page
 * renders every value as React text (CWE-79). p2phost checks every change again (CWE-20, CWE-602).
 */
import type { FormColumn, PageEdit, PageForm, Part, SharedPage } from "./ipc.ts";

/** Types of a column (shareddoc/table.go). */
export const TYPES: readonly { id: string; label: string }[] = [
  { id: "text", label: "Text" }, { id: "number", label: "Number" }, { id: "date", label: "Date" }, { id: "check", label: "Yes or no" },
  { id: "choice", label: "Choice" }, { id: "link", label: "Link" },
];
export const VIEWS: readonly { id: string; label: string }[] = [
  { id: "table", label: "Table" }, { id: "board", label: "Board" }, { id: "calendar", label: "Calendar" }, { id: "gallery", label: "Gallery" },
];
/** The tests of a filter; the last two need no text. */
export const TESTS: readonly { id: string; label: string }[] = [
  { id: "is", label: "is" }, { id: "not", label: "is not" }, { id: "has", label: "contains" }, { id: "less", label: "is less or earlier than" },
  { id: "more", label: "is more or later than" }, { id: "empty", label: "is empty" }, { id: "filled", label: "is not empty" },
];
export const needsText = (test: string): boolean => test !== "empty" && test !== "filled";

export interface Column { id: string; name: string; type: string; options: string[] }
/** One value on each line; empty and repeated ones are left out. */
export const lines = (s: string | undefined): string[] => [...new Set((s ?? "").split("\n").map((x) => x.trim()).filter(Boolean))];
export const list = (s: string | undefined): string[] => (s ? s.split(",") : []);

export interface Table { columns: Column[]; rows: Map<string, Part>; views: Part[]; forms: Part[] }
export function tableOf(p: SharedPage): Table {
  const parts = p.parts ?? [];
  const of = (is: string) => parts.filter((x) => x.is === is);
  return {
    columns: of("col").map((c) => ({ id: c.id, name: c.fields.name ?? "", type: c.fields.type || "text", options: lines(c.fields.options) })),
    rows: new Map(of("row").map((r) => [r.id, r])), views: of("view"), forms: of("form"),
  };
}
/** The rows of a view; all rows when the view is gone. */
export const rowsOf = (p: SharedPage, t: Table, view: string): Part[] =>
  (p.shown?.[view] ?? [...t.rows.keys()]).flatMap((id) => t.rows.get(id) ?? []);
/** The columns that a view does not hide. */
export const visible = (t: Table, view: Part | undefined): Column[] => t.columns.filter((c) => !list(view?.fields.hide).includes(c.id));
/** What stands for a row on a card: its first filled column of text, or else its first filled column. */
export function rowTitle(t: Table, r: Part): string {
  const filled = t.columns.filter((c) => c.type !== "check" && r.fields[c.id]);
  const c = filled.find((x) => x.type === "text") ?? filled[0];
  return c ? r.fields[c.id] : "Empty row";
}

const NUMBER = /^-?[0-9]{1,15}(\.[0-9]{1,10})?$/;
const LINK = /^(https?:\/\/|mailto:)[^\s<>"]+$/;
/** Whether a value fits the type of its column. One that does not is kept and marked. */
export function fits(type: string, v: string): boolean {
  if (v === "") return true;
  if (type === "number") return NUMBER.test(v);
  if (type === "date") return isDay(v);
  if (type === "check") return v === "yes";
  return type !== "link" || LINK.test(v);
}
function isDay(v: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(`${v}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(v);
}

export interface Filter { column: string; test: string; text: string }
/** Reads and writes the filter of a view: COLUMN TEST TEXT on each line. */
export const readFilters = (s: string | undefined): Filter[] => (s ? s.split("\n") : []).map((l) => {
  const [column, test, ...rest] = l.split(" ");
  return { column, test, text: rest.join(" ") };
});
export const writeFilters = (fs: readonly Filter[]): string => fs.map((f) => [f.column, f.test, ...(needsText(f.test) ? [f.text.replaceAll("\n", " ").slice(0, 199)] : [])].join(" ")).join("\n");

/** Adds or takes out one id of a list such as "hide", in the order of `all`. */
export function toggled(s: string | undefined, id: string, on: boolean, all: readonly string[]): string {
  const now = new Set(list(s));
  if (on) now.add(id); else now.delete(id);
  return all.filter((x) => now.has(x)).join(",");
}

export interface Lane { value: string; rows: Part[] }
/** The columns of a board: the choices in their order, then other values that rows have, then rows without a value. */
export function lanes(rows: readonly Part[], by: Column): Lane[] {
  const of = (r: Part) => r.fields[by.id] ?? "";
  const values = by.type === "check" ? ["yes"] : [...new Set([...by.options, ...rows.map(of).filter(Boolean)])];
  return [...values, ""].map((value) => ({ value, rows: rows.filter((r) => of(r) === value) }));
}

/** The weeks of a month ("2026-12") as days, Monday first; days of other months are null. */
export function weeks(month: string): (string | null)[][] {
  const [y, m] = month.split("-").map(Number);
  const first = (new Date(Date.UTC(y, m - 1, 1)).getUTCDay() + 6) % 7;
  const n = new Date(Date.UTC(y, m, 0)).getUTCDate();
  const days = [...Array<null>(first).fill(null), ...Array.from({ length: n }, (_, i) => `${month}-${String(i + 1).padStart(2, "0")}`)];
  while (days.length % 7) days.push(null);
  return Array.from({ length: days.length / 7 }, (_, i) => days.slice(7 * i, 7 * i + 7));
}
/** The month `by` months later. */
export function monthLater(month: string, by: number): string {
  const [y, m] = month.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1 + by, 1)).toISOString().slice(0, 7);
}
/** The month in which a calendar opens: that of the first dated row from today on, else of the last one, else this month. */
export function startMonth(rows: readonly Part[], column: string, today: string): string {
  const days = rows.map((r) => r.fields[column] ?? "").filter(isDay).sort();
  return (days.find((d) => d >= today) ?? days.at(-1) ?? today).slice(0, 7);
}

export const setFields = (id: string, fields: Record<string, string>): PageEdit => ({ do: "set", id, fields });
export const addPart = (is: string, fields: Record<string, string>, after = ""): PageEdit => ({ do: "add", after, is, fields });
/** The change that moves a column one place left (-1) or right (1); null at the end. */
export function moveColumn(t: Table, id: string, by: -1 | 1): PageEdit | null {
  const i = t.columns.findIndex((c) => c.id === id);
  if (i < 0 || !t.columns[i + by]) return null;
  return { do: "move", id, after: by === 1 ? t.columns[i + 1].id : t.columns[i - 2]?.id ?? "" };
}

/** What is wrong with the answers to a form, by column; the program checks them again. */
export function formProblems(f: PageForm, cells: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const c of f.columns) {
    const v = cells[c.id] ?? "";
    if (c.need && !v) out[c.id] = "This must be answered.";
    else if (!fits(c.type, v)) out[c.id] = WRONG[c.type] ?? "This does not fit.";
  }
  return out;
}
export const WRONG: Record<string, string> = { number: "Write a number, such as 12.5.", date: "Write a day as YYYY-MM-DD.", link: "Write a full address that starts with https://.", check: "Choose yes or no." };
/** The columns of the form as this view shows them to its maker. */
export const asked = (t: Table, form: Part): FormColumn[] => t.columns.filter((c) => !form.fields.cols || list(form.fields.cols).includes(c.id))
  .map((c) => ({ id: c.id, name: c.name, type: c.type, options: c.options, need: list(form.fields.need).includes(c.id) }));
