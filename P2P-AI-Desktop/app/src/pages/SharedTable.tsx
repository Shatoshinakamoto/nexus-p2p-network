/**
 * pages/SharedTable.tsx -- a shared table on the page "Shared pages" (plan row DSV-31, docs/features/shared-tables.md).
 *
 * Purpose: the views of a table (table, board, calendar, gallery), its columns, one row in full, and its forms; and the panel in
 * which somebody who is no member fills in a form.
 * Trust boundary: names and cells come from other members, and rows of a form from anybody. They are React text and field values
 * only, never HTML (CWE-79), and links are not opened from here (CWE-601). Rust (pages.rs) and p2phost check every change.
 * Security: a form code opens neither the table nor the answers of others; it is made on the owner's computer only.
 * Dependencies: react, the app's ui components, ipc.ts, table.ts.
 */
import { useEffect, useState } from "react";
import type * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import {
  addPart, asked, fits, formProblems, lanes, lines, list, monthLater, moveColumn, needsText, readFilters, rowsOf, rowTitle, setFields, startMonth, tableOf, TESTS,
  toggled, TYPES, VIEWS, visible, weeks, writeFilters, WRONG, type Column, type Filter, type Table,
} from "../table.ts";
import { Badge, Button, Checkbox, Field, TextArea, Panel, Select, TextInput, cx } from "../components/ui/index.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";

const BOX = "box-border w-full rounded-lg border border-line bg-panel px-2.5 py-2 text-[13px] text-fg";
const CELL = "box-border min-h-9 w-full border-0 bg-transparent px-2 py-1.5 text-[13px] text-fg";
/** Rows that are drawn at first; a table can have 9,900. */
const FIRST = 200;

export type Change = (edits: (p: ipc.SharedPage) => ipc.PageEdit[] | null, then?: (ids: string[]) => void) => Promise<void>;
export type Run = (a: ipc.PageAction) => Promise<ipc.HostingDone | null>;

/** One value. It is saved when the person leaves the field or presses Enter; Escape takes the typing back. */
function Value({ c, value, label, writes, save, cell }: { c: Column | ipc.FormColumn; value: string; label: string; writes: boolean; save: (v: string) => void; cell?: boolean }) {
  const [typed, setTyped] = useState<string | null>(null);
  const v = typed ?? value;
  const done = () => { if (typed !== null && typed !== value) save(typed); setTyped(null); };
  const bad = !fits(c.type, v);
  const look = cx(cell ? CELL : BOX, bad && "text-warn");
  if (c.type === "check") return <input type="checkbox" className="m-2 size-4 accent-[var(--accent)]" aria-label={label} disabled={!writes} checked={v === "yes"} onChange={(e) => save(e.target.checked ? "yes" : "")} />;
  if (c.type === "choice") {
    const options = c.options ?? [];
    return (
      <select className={look} aria-label={label} disabled={!writes} value={v} onChange={(e) => save(e.target.value)}>
        <option value="">{cell ? "" : "Nothing chosen"}</option>
        {v && !options.includes(v) && <option value={v}>{v}</option>}
        {options.map((o) => <option key={o} value={o}>{o}</option>)}
      </select>
    );
  }
  const common = { className: look, "aria-label": label, "aria-invalid": bad || undefined, title: bad ? WRONG[c.type] : undefined, readOnly: !writes, value: v, onBlur: done };
  // A value that is no day stays visible as text, because a date field would show nothing.
  if (c.type === "date" && !bad) return <input type="date" {...common} onChange={(e) => setTyped(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") done(); }} />;
  if (c.type !== "text") return <input type="text" inputMode={c.type === "number" ? "decimal" : undefined} spellCheck={false} {...common} onChange={(e) => setTyped(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") done(); if (e.key === "Escape") setTyped(null); }} />;
  return (
    <textarea rows={cell ? 1 : 3} {...common} className={cx(look, "block resize-none")} maxLength={10_000} onChange={(e) => setTyped(e.target.value)}
      onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); done(); } if (e.key === "Escape") setTyped(null); }} />
  );
}

/** A name that is saved when the person leaves the field. */
function NameField({ label, value, save, max = 100, area }: { label: string; value: string; save: (v: string) => void; max?: number; area?: boolean }) {
  const [t, setT] = useState(value);
  useEffect(() => setT(value), [value]);
  const done = () => { if (t !== value) save(t); };
  return (
    <Field label={label}>
      {area ? <TextArea className={BOX} rows={3} maxLength={max} value={t} onChange={(e) => setT(e.target.value)} onBlur={done} />
        : <TextInput value={t} maxLength={max} onChange={(e) => setT(e.target.value)} onBlur={done} onKeyDown={(e) => { if (e.key === "Enter") done(); }} />}
    </Field>
  );
}

export function SharedTable({ page, writes, change, run, view, setView }: { page: ipc.SharedPage; writes: boolean; change: Change; run: Run; view: string; setView: (id: string) => void }) {
  const t = tableOf(page);
  const [row, setRow] = useState("");
  const [setup, setSetup] = useState<"" | "view" | "columns" | "forms">("");
  const v = t.views.find((x) => x.id === view) ?? t.views[0];
  const rows = rowsOf(page, t, v?.id ?? "");
  const cols = visible(t, v);
  const kind = v?.fields.kind || "table";
  const set = (id: string, fields: Record<string, string>) => void change(() => [setFields(id, fields)]);
  const add = (fields: Record<string, string>, open: boolean) => void change((p) => [addPart("row", fields, p.parts?.at(-1)?.id ?? "")], (ids) => { if (open) setRow(ids[0]); });
  const lane = t.columns.find((c) => c.id === v?.fields.group) ?? t.columns.find((c) => c.type === "choice" || c.type === "check");
  const day = t.columns.find((c) => c.id === v?.fields.date) ?? t.columns.find((c) => c.type === "date");
  const open = t.rows.get(row);
  const tab = (id: typeof setup, label: string) => <Button aria-expanded={setup === id} onClick={() => setSetup(setup === id ? "" : id)}>{label}</Button>;
  return (
    <>
      <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Views">
        {t.views.map((x) => (
          <button key={x.id} type="button" aria-pressed={x.id === v?.id} onClick={() => setView(x.id)}
            className={cx("min-h-9 cursor-pointer rounded-lg border px-3 text-[13px] font-medium", x.id === v?.id ? "border-accent bg-accent-soft text-accent" : "border-line bg-panel text-fg hover:bg-hover")}>{x.fields.name || "View"}</button>
        ))}
        {writes && <Button onClick={() => void change((p) => [addPart("view", { name: "New view", kind: "table" }, p.parts?.at(-1)?.id ?? "")], (ids) => { setView(ids[0]); setSetup("view"); })}>Add a view</Button>}
        <span className="flex-1" />
        {writes && v && tab("view", "This view")}
        {writes && tab("columns", "Columns")}
        {(writes || t.forms.length > 0) && tab("forms", "Forms")}
      </div>
      {setup === "view" && v && writes && <ViewSettings t={t} v={v} set={set} remove={() => void change(() => [{ do: "remove", id: v.id }], () => { setView(""); setSetup(""); })} />}
      {setup === "columns" && writes && <Columns t={t} change={change} set={set} />}
      {setup === "forms" && <Forms page={page} t={t} writes={writes} change={change} set={set} run={run} />}
      {open && <RowPanel t={t} r={open} writes={writes} set={set} close={() => setRow("")} remove={() => void change(() => [{ do: "remove", id: open.id }], () => setRow(""))} />}
      {kind === "table" && <Grid cols={cols} rows={rows} writes={writes} set={set} open={setRow} />}
      {kind === "board" && (lane ? <Board t={t} by={lane} cols={cols} rows={rows} writes={writes} set={set} open={setRow} add={add} />
        : <p className="m-0 text-[13px] text-muted">A board needs a column of the type Choice or Yes or no. Add one under Columns.</p>)}
      {kind === "calendar" && (day ? <Calendar key={day.id} t={t} by={day} rows={rows} writes={writes} open={setRow} add={add} />
        : <p className="m-0 text-[13px] text-muted">A calendar needs a column of the type Date. Add one under Columns.</p>)}
      {kind === "gallery" && <Cards t={t} cols={cols} rows={rows} open={setRow} />}
      <div className="flex flex-wrap items-center gap-3 text-[13px] text-muted">
        {writes && <Button disabled={t.columns.length === 0} onClick={() => add({}, kind !== "table")}>Add a row</Button>}
        <span>{rows.length === t.rows.size ? rows.length === 1 ? "1 row" : `${rows.length} rows` : `${rows.length} of ${t.rows.size} rows`}</span>
      </div>
    </>
  );
}

function More({ all, shown, more }: { all: number; shown: number; more: () => void }) {
  return all > shown ? <div><Button onClick={more}>Show more of the {all} rows</Button></div> : null;
}

function Grid({ cols, rows, writes, set, open }: { cols: Column[]; rows: ipc.Part[]; writes: boolean; set: (id: string, f: Record<string, string>) => void; open: (id: string) => void }) {
  const [n, setN] = useState(FIRST);
  return (
    <>
      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="w-full border-collapse text-[13px]">
          <thead><tr className="bg-well">
            <th scope="col" className="w-16 px-2 py-2 text-left font-medium"><span className="sr-only">Row</span></th>
            {cols.map((c) => <th key={c.id} scope="col" className="min-w-32 border-l border-line px-2 py-2 text-left font-semibold">{c.name || "No name"}</th>)}
          </tr></thead>
          <tbody>
            {rows.slice(0, n).map((r, i) => (
              <tr key={r.id} className="border-t border-line hover:bg-hover">
                <td className="px-1"><button type="button" className="min-h-8 cursor-pointer rounded border-0 bg-transparent px-2 text-muted underline" aria-label={`Open row ${i + 1}`} onClick={() => open(r.id)}>{i + 1}</button></td>
                {cols.map((c) => <td key={c.id} className="border-l border-line p-0 align-top"><Value cell c={c} value={r.fields[c.id] ?? ""} label={`${c.name}, row ${i + 1}`} writes={writes} save={(x) => set(r.id, { [c.id]: x })} /></td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <More all={rows.length} shown={n} more={() => setN(n + 5 * FIRST)} />
    </>
  );
}

/** A value as text on a card. */
const text = (c: Column, v: string) => (c.type === "check" ? (v === "yes" ? c.name : "") : v);

function Card({ t, r, cols, open }: { t: Table; r: ipc.Part; cols: Column[]; open: (id: string) => void }) {
  const title = rowTitle(t, r);
  return (
    <button type="button" onClick={() => open(r.id)} className="flex w-full cursor-pointer flex-col gap-1 rounded-lg border border-line bg-panel p-2.5 text-left text-[13px] text-fg hover:bg-hover">
      <span className="line-clamp-3 break-words font-semibold">{title}</span>
      {cols.map((c) => ({ c, v: text(c, r.fields[c.id] ?? "") })).filter((x) => x.v && x.v !== title).slice(0, 6)
        .map(({ c, v }) => <span key={c.id} className="line-clamp-2 break-words text-muted">{c.type === "check" ? v : `${c.name}: ${v}`}</span>)}
    </button>
  );
}

function Board({ t, by, cols, rows, writes, set, open, add }: {
  t: Table; by: Column; cols: Column[]; rows: ipc.Part[]; writes: boolean; set: (id: string, f: Record<string, string>) => void; open: (id: string) => void; add: (f: Record<string, string>, open: boolean) => void;
}) {
  const [n, setN] = useState(FIRST);
  const all = lanes(rows, by);
  const name = (v: string) => (by.type === "check" ? (v ? by.name : `Not ${by.name}`) : v || `No ${by.name}`);
  return (
    <>
      <div className="flex gap-3 overflow-x-auto pb-2">
        {all.map((l) => (
          <section key={l.value} aria-label={name(l.value)} className="flex w-60 shrink-0 flex-col gap-2 rounded-lg bg-well p-2.5">
            <h3 className="m-0 flex items-center justify-between gap-2 text-[13px] font-semibold"><span className="min-w-0 break-words">{name(l.value)}</span><Badge>{l.rows.length}</Badge></h3>
            {l.rows.slice(0, n).map((r) => (
              <div key={r.id} className="flex flex-col gap-1">
                <Card t={t} r={r} cols={cols.filter((c) => c.id !== by.id)} open={open} />
                {writes && <Select aria-label={`Move ${rowTitle(t, r)} to`} value={l.value} onChange={(e) => set(r.id, { [by.id]: e.target.value })}>
                  {all.map((x) => <option key={x.value} value={x.value}>{name(x.value)}</option>)}
                </Select>}
              </div>
            ))}
            {writes && <Button aria-label={`Add a row to ${name(l.value)}`} onClick={() => add(l.value ? { [by.id]: l.value } : {}, true)}>Add</Button>}
          </section>
        ))}
      </div>
      <More all={rows.length} shown={Math.max(...all.map((l) => l.rows.length)) > n ? n : rows.length} more={() => setN(n + FIRST)} />
    </>
  );
}

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
function Calendar({ t, by, rows, writes, open, add }: { t: Table; by: Column; rows: ipc.Part[]; writes: boolean; open: (id: string) => void; add: (f: Record<string, string>, open: boolean) => void }) {
  const now = new Date();
  const today = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
  const [month, setMonth] = useState(() => startMonth(rows, by.id, today));
  const undated = rows.filter((r) => !r.fields[by.id]).length;
  const title = new Date(`${month}-01T00:00:00`).toLocaleDateString(undefined, { month: "long", year: "numeric" });
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Button aria-label="Month before" onClick={() => setMonth(monthLater(month, -1))}>←</Button>
        <span className="min-w-36 text-center text-[13px] font-semibold" aria-live="polite">{title}</span>
        <Button aria-label="Next month" onClick={() => setMonth(monthLater(month, 1))}>→</Button>
        <Button onClick={() => setMonth(today.slice(0, 7))}>Today</Button>
        {undated > 0 && <span className="text-[13px] text-muted">{undated === 1 ? "1 row has no day." : `${undated} rows have no day.`}</span>}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-2xl table-fixed border-collapse text-[13px]" aria-label={title}>
          <thead><tr>{DAYS.map((d) => <th key={d} scope="col" className="p-1.5 text-left font-medium text-muted">{d}</th>)}</tr></thead>
          <tbody>{weeks(month).map((w, i) => (
            <tr key={i}>{w.map((d, j) => (
              <td key={j} className={cx("h-24 border border-line p-1.5 align-top", !d && "bg-well")}>
                {d && <div className="flex items-center justify-between">
                  <span className={cx(d === today && "rounded-full bg-accent px-1.5 text-on-accent")}>{Number(d.slice(8))}</span>
                  {writes && <button type="button" className="min-h-6 cursor-pointer rounded border-0 bg-transparent px-1.5 text-muted hover:bg-hover" aria-label={`Add a row on ${d}`} onClick={() => add({ [by.id]: d }, true)}>+</button>}
                </div>}
                {d && rows.filter((r) => r.fields[by.id] === d).slice(0, 20).map((r) => (
                  <button key={r.id} type="button" onClick={() => open(r.id)} className="mt-1 block w-full cursor-pointer truncate rounded border-0 bg-accent-soft px-1.5 py-1 text-left text-[13px] text-accent">{rowTitle(t, r)}</button>
                ))}
              </td>
            ))}</tr>
          ))}</tbody>
        </table>
      </div>
    </>
  );
}

function Cards({ t, cols, rows, open }: { t: Table; cols: Column[]; rows: ipc.Part[]; open: (id: string) => void }) {
  const [n, setN] = useState(FIRST);
  return (
    <>
      <div className="grid grid-cols-[repeat(auto-fill,minmax(200px,1fr))] items-start gap-3">{rows.slice(0, n).map((r) => <Card key={r.id} t={t} r={r} cols={cols} open={open} />)}</div>
      <More all={rows.length} shown={n} more={() => setN(n + FIRST)} />
    </>
  );
}

const CARD = "flex flex-col gap-3 rounded-lg border border-line bg-bg p-3";

function RowPanel({ t, r, writes, set, close, remove }: { t: Table; r: ipc.Part; writes: boolean; set: (id: string, f: Record<string, string>) => void; close: () => void; remove: () => void }) {
  return (
    <section className={CARD} aria-label="One row">
      <div className="flex items-center justify-between gap-2"><h3 className="m-0 break-words text-sm font-semibold">{rowTitle(t, r)}</h3><Button onClick={close}>Close row</Button></div>
      <div className="grid gap-3 md:grid-cols-2">
        {t.columns.map((c) => <Field key={c.id} label={c.name || "No name"}><Value key={r.id} c={c} value={r.fields[c.id] ?? ""} label={c.name} writes={writes} save={(x) => set(r.id, { [c.id]: x })} /></Field>)}
      </div>
      {writes && <div><Button variant="danger" onClick={remove}>Delete row</Button></div>}
    </section>
  );
}

function ViewSettings({ t, v, set, remove }: { t: Table; v: ipc.Part; set: (id: string, f: Record<string, string>) => void; remove: () => void }) {
  const f = v.fields;
  const kind = f.kind || "table";
  const saved = readFilters(f.filter);
  const [filters, setFilters] = useState<Filter[]>(saved);
  useEffect(() => setFilters(readFilters(f.filter)), [v.id, f.filter]);
  const keep = (fs: Filter[]) => { setFilters(fs); set(v.id, { filter: writeFilters(fs) }); };
  const change = (i: number, c: Partial<Filter>) => filters.map((x, j) => (j === i ? { ...x, ...c } : x));
  const sort = (f.sort ?? "").replace(/^-/, "");
  const pick = (label: string, field: "group" | "date", types: string[]) => (
    <Field label={label}><Select value={f[field] ?? ""} onChange={(e) => set(v.id, { [field]: e.target.value })}>
      <option value="">The first that fits</option>
      {t.columns.filter((c) => types.includes(c.type)).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
    </Select></Field>
  );
  return (
    <section className={CARD} aria-label="Settings of this view">
      <div className="grid gap-3 md:grid-cols-3">
        <NameField label="Name of the view" value={f.name ?? ""} save={(name) => set(v.id, { name })} />
        <Field label="Show as"><Select value={kind} onChange={(e) => set(v.id, { kind: e.target.value })}>{VIEWS.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}</Select></Field>
        {kind === "board" && pick("Columns of the board", "group", ["choice", "check"])}
        {kind === "calendar" && pick("Day of a row", "date", ["date"])}
        <Field label="Sort by"><Select value={sort} onChange={(e) => set(v.id, { sort: e.target.value })}>
          <option value="">The order of the table</option>{t.columns.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </Select></Field>
        {sort && <Field label="Order"><Select value={f.sort?.startsWith("-") ? "-" : ""} onChange={(e) => set(v.id, { sort: e.target.value + sort })}><option value="">Smallest or A first</option><option value="-">Largest or Z first</option></Select></Field>}
      </div>
      <div className="flex flex-col gap-2">
        <span className="text-[13px] font-medium">Show only rows for which all of these are true</span>
        {filters.map((x, i) => (
          <div key={i} className="flex flex-wrap items-center gap-2">
            <Select className="max-w-44" aria-label={`Condition ${i + 1}: column`} value={x.column} onChange={(e) => keep(change(i, { column: e.target.value }))}>
              {!t.columns.some((c) => c.id === x.column) && <option value={x.column}>A deleted column</option>}
              {t.columns.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </Select>
            <Select className="max-w-52" aria-label={`Condition ${i + 1}: test`} value={x.test} onChange={(e) => keep(change(i, { test: e.target.value }))}>{TESTS.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}</Select>
            {needsText(x.test) && <TextInput className="max-w-52" aria-label={`Condition ${i + 1}: text`} value={x.text} maxLength={190} onChange={(e) => setFilters(change(i, { text: e.target.value }))} onBlur={() => { if (writeFilters(filters) !== (f.filter ?? "")) keep(filters); }} />}
            <Button aria-label={`Remove condition ${i + 1}`} onClick={() => keep(filters.filter((_, j) => j !== i))}>Remove</Button>
          </div>
        ))}
        {filters.length < 20 && t.columns.length > 0 && <div><Button onClick={() => keep([...filters, { column: t.columns[0].id, test: "filled", text: "" }])}>Add a condition</Button></div>}
      </div>
      <fieldset className="m-0 flex flex-wrap gap-x-4 gap-y-1 border-0 p-0">
        <legend className="mb-1 p-0 text-[13px] font-medium">Columns in this view</legend>
        {t.columns.map((c) => <Checkbox key={c.id} label={c.name || "No name"} checked={!list(f.hide).includes(c.id)} onChange={(on) => set(v.id, { hide: toggled(f.hide, c.id, !on, t.columns.map((x) => x.id)) })} />)}
      </fieldset>
      {t.views.length > 1 && <div><Button variant="danger" onClick={remove}>Delete this view</Button></div>}
    </section>
  );
}

function Columns({ t, change, set }: { t: Table; change: Change; set: (id: string, f: Record<string, string>) => void }) {
  const confirm = useConfirm();
  const remove = async (c: Column) => {
    const n = [...t.rows.values()].filter((r) => r.fields[c.id]).length;
    if (n && !await confirm({ title: `Delete the column ${c.name}?`, yes: "Delete column", danger: true, body: `${n} rows have something in it. It is not shown any more, for all members.` })) return;
    await change(() => [{ do: "remove", id: c.id }]);
  };
  return (
    <section className={CARD} aria-label="Columns of the table">
      {t.columns.map((c, i) => (
        <div key={c.id} className="flex flex-wrap items-end gap-2 border-b border-line pb-3">
          <NameField label={`Column ${i + 1}`} value={c.name} save={(name) => set(c.id, { name })} />
          <Field label="Type"><Select aria-label={`Type of column ${i + 1}`} value={c.type} onChange={(e) => set(c.id, { type: e.target.value })}>{TYPES.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}</Select></Field>
          {c.type === "choice" && <NameField area max={5000} label="Choices, one on each line" value={c.options.join("\n")} save={(o) => set(c.id, { options: lines(o).join("\n") })} />}
          <Button aria-label={`Move column ${i + 1} left`} disabled={i === 0} onClick={() => void change((p) => { const m = moveColumn(tableOf(p), c.id, -1); return m && [m]; })}>←</Button>
          <Button aria-label={`Move column ${i + 1} right`} disabled={i === t.columns.length - 1} onClick={() => void change((p) => { const m = moveColumn(tableOf(p), c.id, 1); return m && [m]; })}>→</Button>
          <Button aria-label={`Delete column ${i + 1}`} variant="danger" onClick={() => void remove(c)}>Delete</Button>
        </div>
      ))}
      <div><Button disabled={t.columns.length >= 100} onClick={() => void change((p) => [addPart("col", { name: `Column ${t.columns.length + 1}`, type: "text" }, tableOf(p).columns.at(-1)?.id ?? "")])}>Add a column</Button></div>
      <p className="m-0 text-[13px] text-muted">A cell is kept as it was typed, so changing the type of a column loses nothing.</p>
    </section>
  );
}

function Forms({ page, t, writes, change, set, run }: { page: ipc.SharedPage; t: Table; writes: boolean; change: Change; set: (id: string, f: Record<string, string>) => void; run: Run }) {
  const app = useApp();
  const [busy, setBusy] = useState(false);
  const owner = page.role === "owner";
  const all = t.columns.map((c) => c.id);
  const copy = async (id: string) => {
    setBusy(true);
    const r = await run({ do: "form", page: page.id, form: id });
    setBusy(false);
    if (!r) return;
    try { await navigator.clipboard.writeText((r.data as { code: string }).code); app.say("Form code copied. Give it to everybody who should fill in the form."); } catch { app.fail("The clipboard could not be used."); }
  };
  return (
    <section className={CARD} aria-label="Forms of the table">
      <p className="m-0 text-[13px] text-muted">People who are not members send a row with the desktop app. Only the owner of the table can read an answer before it is in the table. An answer does not prove who sent it.</p>
      {t.forms.map((f, i) => {
        const on = f.fields.open === "yes";
        const questions = asked(t, f);
        const cols = questions.map((c) => c.id).join(",");
        return (
          <div key={f.id} className="flex flex-col gap-3 border-b border-line pb-3">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="m-0 min-w-0 break-words text-[13px] font-semibold">{f.fields.title || `Form ${i + 1}`}</h3>
              <Badge tone={on ? "ok" : "muted"}>{on ? "Open" : "Closed"}</Badge>
              {page.forms?.[f.id] !== undefined && <span className="text-[13px] text-muted">{page.forms[f.id] === 1 ? "1 answer" : `${page.forms[f.id]} answers`}</span>}
            </div>
            {writes && <>
              <div className="grid gap-3 md:grid-cols-2">
                <NameField label="Title of the form" max={200} value={f.fields.title ?? ""} save={(title) => set(f.id, { title })} />
                <NameField area label="What the person should know" max={2000} value={f.fields.note ?? ""} save={(note) => set(f.id, { note })} />
              </div>
              <table className="w-fit border-collapse text-[13px]">
                <thead><tr><th scope="col" className="pr-4 text-left font-medium">Column</th><th scope="col" className="pr-4 font-medium">Ask for it</th><th scope="col" className="font-medium">Must be answered</th></tr></thead>
                <tbody>{t.columns.map((c) => {
                  const ask = questions.find((x) => x.id === c.id);
                  return (
                    <tr key={c.id}><td className="pr-4">{c.name}</td>
                      <td className="text-center"><input type="checkbox" className="size-4 accent-[var(--accent)]" aria-label={`Ask for ${c.name}`} checked={!!ask} disabled={!!ask && questions.length === 1} onChange={(e) => set(f.id, { cols: toggled(cols, c.id, e.target.checked, all), ...(e.target.checked ? {} : { need: toggled(f.fields.need, c.id, false, all) }) })} /></td>
                      <td className="text-center"><input type="checkbox" className="size-4 accent-[var(--accent)]" aria-label={`${c.name} must be answered`} disabled={!ask} checked={ask?.need ?? false} onChange={(e) => set(f.id, { need: toggled(f.fields.need, c.id, e.target.checked, all) })} /></td></tr>
                  );
                })}</tbody>
              </table>
              <div className="flex flex-wrap gap-2">
                <Button onClick={() => set(f.id, { open: on ? "" : "yes" })}>{on ? "Close form" : "Open form"}</Button>
                {on && owner && page.providers > 0 && <Button variant="primary" disabled={busy} onClick={() => void copy(f.id)}>Copy form code</Button>}
                <Button variant="danger" onClick={() => void change(() => [{ do: "remove", id: f.id }])}>Delete form</Button>
              </div>
            </>}
            {on && page.providers === 0 && <p className="m-0 text-[13px] text-warn">Answers need a provider. Add one on the page Storage and sites.</p>}
            {on && !owner && <p className="m-0 text-[13px] text-muted">Only the owner of the table can give out the form code.</p>}
          </div>
        );
      })}
      {writes && <div><Button disabled={t.columns.length === 0} onClick={() => void change((p) => [addPart("form", { title: page.title.slice(0, 200) }, p.parts?.at(-1)?.id ?? "")])}>Add a form</Button></div>}
    </section>
  );
}

/** Fills in the form behind a code. The person needs no table and is not named. */
export function FillForm({ run }: { run: Run }) {
  const app = useApp();
  const [code, setCode] = useState("");
  const [form, setForm] = useState<ipc.PageForm | null>(null);
  const [cells, setCells] = useState<Record<string, string>>({});
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const problems = form ? formProblems(form, cells) : {};
  const show = async () => {
    setBusy(true);
    const r = await run({ do: "fill", code: code.trim() });
    setBusy(false);
    if (r) { setForm(r.data as ipc.PageForm); setCells({}); setTried(false); }
  };
  const send = async () => {
    setTried(true);
    if (Object.keys(problems).length) return;
    setBusy(true);
    const r = await run({ do: "fill", code: code.trim(), cells: Object.fromEntries(Object.entries(cells).filter(([, v]) => v)) });
    setBusy(false);
    if (r) { setForm(null); setCode(""); app.say("Your answer is sent. It is in the table after the owner's computer looks for it."); }
  };
  return (
    <Panel title="Fill in a form" note="Paste a form code that somebody gave you. Only the owner of the table can read what you send. They do not learn who you are unless you write it; the providers named in the code see your network address.">
      {!form && <>
        <TextInput autoComplete="off" aria-label="Form code" value={code} onChange={(e) => setCode(e.target.value)} />
        <div><Button disabled={busy || !code.trim()} onClick={() => void show()}>Show form</Button></div>
      </>}
      {form && <>
        <h3 className="m-0 break-words text-sm font-semibold">{form.title}</h3>
        {form.note && <p className="m-0 whitespace-pre-wrap break-words text-[13px]">{form.note}</p>}
        {form.columns.map((c) => (
          <div key={c.id} className="flex flex-col gap-1">
            <Field label={`${c.name}${c.need ? " (needed)" : ""}`}><FormInput c={c} value={cells[c.id] ?? ""} set={(v) => setCells((o) => ({ ...o, [c.id]: v }))} /></Field>
            {tried && problems[c.id] && <span className="text-[13px] text-err" role="alert">{problems[c.id]}</span>}
          </div>
        ))}
        <div className="flex gap-2"><Button variant="primary" disabled={busy || !Object.values(cells).some(Boolean)} onClick={() => void send()}>Send answer</Button><Button onClick={() => setForm(null)}>Cancel</Button></div>
      </>}
    </Panel>
  );
}

/** One question. Unlike a cell it keeps every key press, because nothing is saved before "Send answer". */
function FormInput({ c, value, set }: { c: ipc.FormColumn; value: string; set: (v: string) => void }) {
  if (c.type === "check" || c.type === "choice") return <Value c={c} value={value} label={c.name} writes save={set} />;
  if (c.type === "text") return <textarea className={BOX} rows={2} aria-label={c.name} maxLength={10_000} value={value} onChange={(e) => set(e.target.value)} />;
  return <TextInput type={c.type === "date" ? "date" : "text"} aria-label={c.name} value={value} onChange={(e) => set(e.target.value)} />;
}
