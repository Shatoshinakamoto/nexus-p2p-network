/**
 * pages/SharedPages.tsx -- "Shared pages": write pages, tables and canvases with other people, also offline (plan rows DSV-30 to
 * DSV-32, docs/features/shared-pages.md).
 *
 * Purpose: the list of pages; an editor made of blocks; the members and their invite codes; export, and the page as a site. A
 * table is in SharedTable.tsx and a canvas in SharedCanvas.tsx; this file loads, saves and syncs all three.
 * Every change is saved on this computer at once and sent to the providers by a sync: when a page is opened, every 30 seconds
 * while it is open, a moment after a change, and on "Sync now".
 * Trust boundary: other members write the text. It is shown in text areas and as React text only, never as HTML (CWE-79), and
 * links are not opened from here (CWE-601). Rust (pages.rs) and p2phost check every action.
 * Security: an invite code opens the page, so it is shown only after the person asked for it, and is not kept (CWE-522). Two
 * versions of one block are both shown; the person decides, no text is dropped unseen.
 * Dependencies: react, the app's ui components, ipc.ts, sharedPages.ts, SharedTable.tsx, SharedCanvas.tsx.
 */
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { content, enter, isList, KINDS, MAX_INDENT, moveBlock, numberOf, pageState, roleText, setBlock, exportsOf, KIND_NAMES, partsToExport, syncProblems, typedMark } from "../sharedPages.ts";
import { Badge, Button, Checkbox, Field, Panel, Select, TextInput, cx } from "../components/ui/index.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";
import { FillForm, SharedTable, type Run } from "./SharedTable.tsx";
import { SharedCanvas } from "./SharedCanvas.tsx";
import { toPng } from "../canvasPng.ts";

const AREA = "box-border w-full rounded-lg border border-line bg-panel px-2.5 py-2 font-mono text-xs text-fg";
const SYNC_EVERY = 30_000;
const SAVE_AFTER = 1_000;
const SEND_AFTER = 3_000;
/** Most bytes of a CSV file; the program takes half of a whole document (12 MiB). */
const MAX_CSV = 6 << 20;

export function SharedPagesPage() {
  const app = useApp();
  const dir = app.dir.trim();
  const [ready, setReady] = useState<boolean | null>(null);
  const [pages, setPages] = useState<ipc.SharedPage[]>([]);
  const [open, setOpen] = useState("");
  /** Runs one action; the program's own message is shown when it fails. */
  const run = useCallback<Run>(async (a) => {
    const r = await ipc.pagesAction(dir, a);
    if (!r.ok) { app.fail(r.error); return null; }
    if (!r.value.ok) { app.fail(r.value.message || "It failed."); return null; }
    return r.value;
  }, [dir]);
  const list = useCallback(async () => {
    const r = await run({ do: "list" });
    if (r && Array.isArray(r.data)) setPages(r.data as ipc.SharedPage[]);
  }, [run]);
  const look = useCallback(async () => {
    if (!dir) return;
    const r = await ipc.hostingStatus(dir);
    if (!r.ok) { app.fail(r.error); return; }
    setReady(r.value.program_found && r.value.owner_ready);
    if (r.value.program_found && r.value.owner_ready) await list();
    else if (!r.value.program_found) app.fail("The program p2phost is missing in the setup folder's native-bin.");
  }, [dir, list]);
  useEffect(() => { setOpen(""); setReady(null); void look(); }, [look]);
  if (!dir) return <Panel title="No setup folder open" note="Open this computer's setup folder on the Setup page first." />;
  if (ready === null) return <Panel title="Shared pages" note="Reading your pages." />;
  if (!ready) {
    const init = async () => { const r = await ipc.hostingAction(dir, { do: "init" }); if (r.ok && r.value.ok) await look(); else app.fail(r.ok ? r.value.message : r.error); };
    return (
      <Panel title="Shared pages" note="Write pages with people you choose. They work without internet and meet again later; no company holds them.">
        <div><Button variant="primary" onClick={() => void init()}>Set up shared pages</Button></div>
        <p className="m-0 text-[13px] text-muted">This makes your secret key on this computer, the same one that "Storage and sites" uses. Nothing is sent.</p>
      </Panel>
    );
  }
  if (open) return <OpenPage key={open} id={open} run={run} close={() => { setOpen(""); void list(); }} />;
  return <PageList pages={pages} run={run} open={setOpen} />;
}

/** All pages, and the two ways to get one: start it, or join it with a code. */
function PageList({ pages, run, open }: { pages: ipc.SharedPage[]; run: Run; open: (id: string) => void }) {
  const app = useApp();
  const [title, setTitle] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<ipc.DocKind>("page");
  const [text, setText] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const act = async (a: ipc.PageAction) => {
    setBusy(true);
    const r = await run(a);
    setBusy(false);
    if (r) open((r.data as ipc.SharedPage).id);
  };
  return (
    <>
      <Panel title="Your pages">
        {pages.length === 0 && <p className="m-0 text-[13px] text-muted">None yet. Start one below, or join one with a code.</p>}
        <ul className="m-0 flex list-none flex-col gap-2 p-0">
          {pages.map((p) => {
            const s = pageState(p, Date.now());
            return (
              <li key={p.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line p-3 text-[13px]">
                <Button onClick={() => open(p.id)} aria-label={`Open ${p.title}`}>Open</Button>
                <span className="min-w-0 break-words font-semibold">{p.title}</span>
                {p.kind !== "page" && <Badge>{KIND_NAMES[p.kind]}</Badge>}
                <span className="text-muted">{p.members.length === 1 ? "only you" : `${p.members.length} members`}{p.role && `, ${roleText(p.role).toLowerCase()}`}</span>
                <Badge tone={s.tone}>{s.text}</Badge>
              </li>
            );
          })}
        </ul>
      </Panel>
      <Panel title="Start something new" note="It is only on this computer until you add a provider on the page Storage and sites. Providers can only see sealed blocks.">
        <div className="grid gap-3 md:grid-cols-3">
          <Field label="What it is"><Select value={kind} onChange={(e) => { setKind(e.target.value as ipc.DocKind); setText(""); }}>
            <option value="page">A page of text</option><option value="table">A table, with boards, calendars and forms</option><option value="canvas">A canvas to draw on</option>
          </Select></Field>
          <Field label="Title"><TextInput value={title} maxLength={200} onChange={(e) => setTitle(e.target.value)} /></Field>
          <Field label="Your name" hint="The other members of the page see it. Providers do not."><TextInput value={name} maxLength={64} onChange={(e) => setName(e.target.value)} /></Field>
        </div>
        {kind !== "canvas" && <details className="text-[13px]">
          <summary className="cursor-pointer">{kind === "table" ? "Start from a CSV file" : "Start from text or Markdown"}</summary>
          {kind === "table" && <input type="file" accept=".csv,.tsv,.txt,text/csv" aria-label="CSV file" className="mt-2 text-[13px]" onChange={(e) => {
            const f = e.target.files?.[0];
            if (!f) return;
            if (f.size > MAX_CSV) { app.fail("This file is bigger than 6 MB."); return; }
            void f.text().then((t) => { setText(t); setTitle((o) => o || f.name.replace(/\.[^.]*$/, "")); });
          }} />}
          <textarea className={cx(AREA, "mt-2")} rows={6} spellCheck={false} aria-label={kind === "table" ? "CSV text" : "Text or Markdown"} value={text} onChange={(e) => setText(e.target.value)}
            placeholder={kind === "table" ? "Or paste it here. The first line has the names of the columns." : "Paste it here. Headings, lists, to-dos, quotes and code become blocks."} />
        </details>}
        <div><Button variant="primary" disabled={busy || !title.trim() || !name.trim()} onClick={() => void act({ do: "new", kind, title: title.trim(), name: name.trim(), text })}>{`Start ${KIND_NAMES[kind].toLowerCase()}`}</Button></div>
      </Panel>
      <Panel title="Join a page" note="Paste the invite code that the owner of the page sent you. This computer then connects to the providers named in it, so use only codes from people you know.">
        <TextInput type="password" autoComplete="off" aria-label="Invite code" value={code} onChange={(e) => setCode(e.target.value)} />
        <div><Button disabled={busy || !code.trim()} onClick={() => void act({ do: "join", code: code.trim() })}>Join page</Button></div>
      </Panel>
      <FillForm run={run} />
    </>
  );
}

/** The block that is being typed in. `base` is the block as it was last read or saved. */
interface Draft { base: ipc.PageBlock; text: string }

function OpenPage({ id, run, close }: { id: string; run: Run; close: () => void }) {
  const app = useApp();
  const [page, setPage] = useState<ipc.SharedPage | null>(null);
  const [draft, setDraftState] = useState<Draft | null>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [syncing, setSyncing] = useState(false);
  const [view, setView] = useState("");
  const draftRef = useRef<Draft | null>(null);
  const setDraft = (d: Draft | null) => { draftRef.current = d; setDraftState(d); };
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const busySync = useRef(false);
  const alive = useRef(true);
  const timers = useRef<{ save?: number; send?: number }>({});
  const focus = useRef<{ id: string; at: number } | null>(null);
  const areas = useRef(new Map<string, HTMLTextAreaElement>());

  /** One change after the other, so each one starts from what the last one left. */
  const next = <T,>(f: () => Promise<T>): Promise<T> => { const p = queue.current.then(f, f); queue.current = p.catch(() => undefined); return p; };
  const send = async (edits: ipc.PageEdit[]): Promise<string[] | null> => {
    const r = await run({ do: "edit", page: id, edits });
    if (!r) return null;
    const a = r.data as { ids: string[]; page: ipc.SharedPage };
    if (alive.current) setPage(a.page);
    window.clearTimeout(timers.current.send);
    if (alive.current) timers.current.send = window.setTimeout(() => void sync(), SEND_AFTER);
    return a.ids;
  };
  /** Saves what is typed. The text stays in the field when saving fails. */
  const saveNow = async (): Promise<boolean> => {
    const d = draftRef.current;
    if (!d || d.text === d.base.text) return true;
    const mark = typedMark({ ...content(d.base), text: d.text });
    const block = mark ?? { ...content(d.base), text: d.text };
    const r = await run({ do: "edit", page: id, edits: [setBlock(d.base, block)] });
    if (!r) return false;
    const p = (r.data as { page: ipc.SharedPage }).page;
    const b = p.blocks?.find((x) => x.id === d.base.id);
    const now = draftRef.current;
    if (alive.current) {
      setPage(p);
      // Typing went on while it was saved: only the base moves. A mark such as "- " went into the kind and leaves the text.
      if (b && now?.base.id === b.id) setDraft({ base: b, text: mark && now.text.endsWith(mark.text) ? now.text.slice(d.text.length - mark.text.length) : now.text });
      window.clearTimeout(timers.current.send);
      timers.current.send = window.setTimeout(() => void sync(), SEND_AFTER);
    }
    return true;
  };
  const save = () => next(saveNow);
  const change = (edits: (p: ipc.SharedPage) => ipc.PageEdit[] | null, then?: (ids: string[]) => void) => next(async () => {
    if (!await saveNow()) return;
    const p = latest.current;
    const e = p && edits(p);
    if (!e?.length) return;
    const ids = await send(e);
    if (ids && alive.current) { setDraft(null); then?.(ids); }
  });
  const latest = useRef<ipc.SharedPage | null>(null);
  latest.current = page;

  const show = () => next(async () => { const r = await run({ do: "show", page: id }); if (r && alive.current) setPage(r.data as ipc.SharedPage); });
  const sync = async (asked = false) => {
    if (busySync.current || (!asked && latest.current && (latest.current.removed || latest.current.providers === 0))) return;
    busySync.current = true;
    if (alive.current) setSyncing(true);
    await save();
    // Without internet this fails every time; that is normal, so only a sync that the person asked for shows a message.
    const r = await ipc.pagesAction(app.dir.trim(), { do: "sync", page: id });
    busySync.current = false;
    if (!alive.current) return;
    setSyncing(false);
    const why = r.ok ? (r.value.ok ? syncProblems(r.value.data) : [r.value.message]) : [r.error];
    setProblems(why);
    if (asked && why.length === 0) app.say("The page is up to date.");
    await show();
  };
  useEffect(() => {
    alive.current = true;
    void show().then(() => sync());
    const t = window.setInterval(() => void sync(), SYNC_EVERY);
    return () => {
      void save(); // what was typed last is never lost by leaving the page
      alive.current = false;
      window.clearInterval(t);
      window.clearTimeout(timers.current.save);
      window.clearTimeout(timers.current.send);
    };
  }, [id]);
  useLayoutEffect(() => {
    for (const a of areas.current.values()) { a.style.height = "auto"; a.style.height = `${a.scrollHeight}px`; }
    const f = focus.current;
    const a = f && areas.current.get(f.id);
    if (f && a) { focus.current = null; a.focus(); a.setSelectionRange(f.at, f.at); }
  });

  if (!page) return <Panel title="Shared page" note="Reading the page." actions={<Button onClick={close}>Back to all pages</Button>} />;
  const blocks = page.blocks ?? [];
  const writes = !page.removed && (page.role === "owner" || page.role === "editor");
  const state = pageState(page, Date.now());
  const type = (b: ipc.PageBlock, text: string) => {
    setDraft({ base: draftRef.current?.base.id === b.id ? draftRef.current.base : b, text });
    window.clearTimeout(timers.current.save);
    timers.current.save = window.setTimeout(() => void save(), SAVE_AFTER);
  };
  const find = (p: ipc.SharedPage, bid: string) => p.blocks?.find((x) => x.id === bid);
  const set = (bid: string, c: Partial<ipc.PageBlockText>) => void change((p) => { const b = find(p, bid); return b ? [setBlock(b, c)] : null; });
  const remove = (bid: string) => {
    const i = blocks.findIndex((b) => b.id === bid);
    const before = blocks[i - 1];
    void change((p) => { const b = find(p, bid); return b ? [{ do: "remove", id: b.id, rev: b.rev }] : null; }, () => { if (before) focus.current = { id: before.id, at: before.text.length }; });
  };
  const add = (after: string) => void change(() => [{ do: "add", after, block: { kind: "p", text: "" } }], (ids) => { focus.current = { id: ids[0], at: 0 }; });
  const key = (e: KeyboardEvent<HTMLTextAreaElement>, b: ipc.PageBlock) => {
    const el = e.currentTarget;
    if (e.nativeEvent.isComposing) return;
    if (e.key === "Enter" && !e.shiftKey && b.kind !== "code") {
      e.preventDefault();
      const [text, from, to] = [el.value, el.selectionStart, el.selectionEnd];
      window.clearTimeout(timers.current.save);
      const base = draftRef.current?.base.id === b.id ? draftRef.current.base : b;
      setDraft(null); // the split below saves the text in one step
      void next(async () => {
        const x = enter(base, text, from, to);
        const ids = await send(x.edits);
        if (!ids) { setDraft({ base, text }); return; }
        focus.current = x.added >= 0 ? { id: ids[x.added], at: 0 } : { id: b.id, at: 0 };
        setPage((p) => p && { ...p });
      });
    } else if (e.key === "Backspace" && el.value === "" && blocks.length > 1) {
      e.preventDefault();
      remove(b.id);
    }
  };

  return (
    <>
      <Panel actions={<div className="flex flex-wrap gap-2"><Button disabled={syncing || page.providers === 0} onClick={() => void sync(true)}>Sync now</Button><Button onClick={() => void save().then(close)}>Back to all pages</Button></div>}>
        <TitleField key={page.title} title={page.title} writes={writes} save={(title) => void change(() => [{ do: "title", title }])} />
        <div className="flex flex-wrap items-center gap-2 text-[13px]" aria-live="polite">
          <Badge round tone={state.tone}>{syncing ? "Syncing" : state.text}</Badge>
          {!writes && !page.removed && <span className="text-muted">You can read this page. Ask its owner if you want to write.</span>}
        </div>
        {problems.length > 0 && <ul className="m-0 pl-5 text-[13px] text-warn">{problems.map((p, i) => <li key={i}>{p}</li>)}</ul>}
        {page.kind === "table" && <SharedTable page={page} writes={writes} change={change} run={run} view={view} setView={setView} />}
        {page.kind === "canvas" && <SharedCanvas page={page} writes={writes} change={change} />}
        {page.kind === "page" && <div className="flex flex-col gap-0.5" role="list" aria-label="Blocks of the page">
          {blocks.map((b, i) => (
            <div key={b.id} role="listitem" className={cx("group flex items-start gap-2 rounded-lg px-1 hover:bg-hover focus-within:bg-hover", INDENT[b.indent ?? 0])}>
              <BlockMark b={b} n={b.kind === "ol" ? numberOf(blocks, i) : 0} writes={writes} toggle={(done) => set(b.id, { done })} />
              <div className="flex min-w-0 flex-1 flex-col">
                {b.kind === "rule" ? <hr className="my-3 w-full border-0 border-t border-line" /> : (
                  <textarea
                    ref={(el) => { if (el) areas.current.set(b.id, el); else areas.current.delete(b.id); }}
                    rows={1} readOnly={!writes} aria-label={`${KINDS.find((k) => k.id === b.kind)?.label ?? "Text"}, block ${i + 1}`}
                    className={cx("box-border w-full resize-none overflow-hidden border-0 bg-transparent py-1 text-fg outline-none", LOOK[b.kind] ?? LOOK.p, b.done && "text-muted line-through")}
                    value={draft?.base.id === b.id ? draft.text : b.text}
                    onChange={(e) => type(b, e.target.value)} onKeyDown={(e) => writes && key(e, b)} onBlur={() => void save()}
                  />
                )}
                {b.others?.map((o, j) => (
                  <div key={j} className="mb-1 flex flex-wrap items-center gap-2 rounded-lg bg-warn-soft p-2 text-[13px]" role="note">
                    <span className="min-w-0 flex-1 whitespace-pre-wrap break-words"><b>Written at the same time: </b>{o.text || "(empty)"}</span>
                    {writes && <Button onClick={() => set(b.id, content(o))}>Use this one</Button>}
                    {writes && j === 0 && <Button onClick={() => set(b.id, {})}>Keep the one above</Button>}
                  </div>
                ))}
              </div>
              {writes && (
                <div className="flex items-center gap-1 opacity-0 focus-within:opacity-100 group-focus-within:opacity-100 group-hover:opacity-100">
                  <Select className="max-w-32" aria-label={`Kind of block ${i + 1}`} value={b.kind} onChange={(e) => set(b.id, { kind: e.target.value, ...(isList(e.target.value) ? {} : { indent: 0, done: false }) })}>
                    {KINDS.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}
                  </Select>
                  {isList(b.kind) && <Button aria-label={`Move block ${i + 1} left`} disabled={!b.indent} onClick={() => set(b.id, { indent: (b.indent ?? 0) - 1 })}>←</Button>}
                  {isList(b.kind) && <Button aria-label={`Move block ${i + 1} right`} disabled={(b.indent ?? 0) >= MAX_INDENT} onClick={() => set(b.id, { indent: (b.indent ?? 0) + 1 })}>→</Button>}
                  <Button aria-label={`Move block ${i + 1} up`} disabled={i === 0} onClick={() => void change((p) => { const m = moveBlock(p.blocks ?? [], b.id, -1); return m && [m]; })}>↑</Button>
                  <Button aria-label={`Move block ${i + 1} down`} disabled={i === blocks.length - 1} onClick={() => void change((p) => { const m = moveBlock(p.blocks ?? [], b.id, 1); return m && [m]; })}>↓</Button>
                  <Button aria-label={`Delete block ${i + 1}`} variant="danger" onClick={() => remove(b.id)}>Delete</Button>
                </div>
              )}
            </div>
          ))}
        </div>}
        {writes && page.kind === "page" && <div><Button onClick={() => add(blocks.at(-1)?.id ?? "")}>Add a block</Button></div>}
      </Panel>
      <Members page={page} run={run} show={show} />
      <Outside page={page} run={run} close={close} flush={save} />
    </>
  );
}

const INDENT = ["", "ml-6", "ml-12", "ml-18", "ml-24", "ml-30", "ml-36"];
const LOOK: Record<string, string> = {
  p: "text-sm", h1: "text-xl font-semibold", h2: "text-lg font-semibold", h3: "text-base font-semibold", li: "text-sm", ol: "text-sm", todo: "text-sm",
  quote: "border-l-2 border-line pl-3 text-sm italic", code: "rounded-lg bg-well px-2 font-mono text-xs",
};

/** What stands in front of a list item. */
function BlockMark({ b, n, writes, toggle }: { b: ipc.PageBlock; n: number; writes: boolean; toggle: (done: boolean) => void }) {
  if (b.kind === "todo") return <input type="checkbox" className="mt-2 size-4 accent-[var(--accent)]" aria-label={`Done: ${b.text}`} disabled={!writes} checked={b.done ?? false} onChange={(e) => toggle(e.target.checked)} />;
  if (b.kind === "li") return <span className="pt-1 text-sm" aria-hidden>•</span>;
  if (b.kind === "ol") return <span className="pt-1 text-sm" aria-hidden>{n}.</span>;
  return null;
}

function TitleField({ title, writes, save }: { title: string; writes: boolean; save: (t: string) => void }) {
  const [t, setT] = useState(title);
  const done = () => { if (t.trim() && t.trim() !== title) save(t.trim()); else setT(title); };
  return (
    <input className="box-border w-full border-0 bg-transparent text-2xl font-semibold text-fg outline-none" aria-label="Title of the page" maxLength={200} readOnly={!writes} value={t}
      onChange={(e) => setT(e.target.value)} onBlur={done} onKeyDown={(e) => { if (e.key === "Enter") e.currentTarget.blur(); }} />
  );
}

/** Who is on the page. Only the owner can invite and remove. */
function Members({ page, run, show }: { page: ipc.SharedPage; run: Run; show: () => Promise<unknown> }) {
  const app = useApp();
  const confirm = useConfirm();
  const [name, setName] = useState("");
  const [editor, setEditor] = useState(true);
  const [code, setCode] = useState<{ name: string; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const owner = page.role === "owner";
  const act = async (a: ipc.PageAction) => {
    setBusy(true);
    const r = await run(a);
    const problem = (r?.data as { problem?: string } | null)?.problem;
    if (problem) app.fail(problem);
    await show();
    setBusy(false);
    return r;
  };
  const invite = async () => {
    const r = await act({ do: "invite", page: page.id, name: name.trim(), editor });
    if (r) { setCode({ name: name.trim(), text: String((r.data as { code: string }).code) }); setName(""); }
  };
  const remove = async (m: { id: string; name: string }) => {
    if (await confirm({ title: `Remove ${m.name} from this page?`, yes: "Remove", danger: true,
      body: "What is written from now on is sealed with a new key that this person does not get. What they could read before stays with them." })) await act({ do: "remove_member", page: page.id, member: m.id });
  };
  const copy = async () => { try { await navigator.clipboard.writeText(code?.text ?? ""); app.say("Invite code copied."); } catch { app.fail("The clipboard could not be used."); } };
  return (
    <Panel title="Members">
      <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
        {page.members.map((m) => (
          <li key={m.id} className="flex flex-wrap items-center gap-2 text-[13px]">
            <span className="font-medium">{m.name}{m.id === page.me && " (you)"}</span>
            <Badge>{roleText(m.role)}</Badge>
            {owner && m.role !== "owner" && <Button disabled={busy} aria-label={`Remove ${m.name}`} onClick={() => void remove(m)}>Remove</Button>}
          </li>
        ))}
      </ul>
      {owner && page.providers === 0 && <p className="m-0 text-[13px] text-muted">To invite others, first add a provider on the page Storage and sites, then press Sync now here.</p>}
      {owner && page.providers > 0 && (
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Name of the new member"><TextInput value={name} maxLength={64} onChange={(e) => setName(e.target.value)} /></Field>
          <Checkbox label="May write" checked={editor} onChange={setEditor} />
          <Button disabled={busy || !name.trim()} onClick={() => void invite()}>Make an invite code</Button>
        </div>
      )}
      {code && (
        <div className="flex flex-col gap-2 rounded-lg bg-warn-soft p-3 text-[13px]" role="status">
          <span>Send this code to {code.name} only, over a private channel. Whoever has it can open the page as {code.name}. It is not shown again.</span>
          <code className="max-h-24 overflow-auto break-all rounded bg-panel px-1.5 py-0.5 text-xs">{code.text}</code>
          <div className="flex gap-2"><Button onClick={() => void copy()}>Copy code</Button><Button onClick={() => setCode(null)}>Done</Button></div>
        </div>
      )}
    </Panel>
  );
}

/** The page as text, as a website, and the way out. */
function Outside({ page, run, close, flush }: { page: ipc.SharedPage; run: Run; close: () => void; flush: () => Promise<unknown> }) {
  const app = useApp();
  const confirm = useConfirm();
  const [site, setSite] = useState("");
  const [part, setPart] = useState("");
  const choices = partsToExport(page);
  const which = choices.some((c) => c.id === part) ? part : "";
  const owner = page.role === "owner";
  const markdown = async () => {
    await flush();
    const r = await run({ do: "export", page: page.id });
    if (!r) return;
    try { await navigator.clipboard.writeText(String((r.data as { markdown: string }).markdown)); app.say("The page is in the clipboard as Markdown."); } catch { app.fail("The clipboard could not be used."); }
  };
  const file = async (format: "md" | "html" | "csv" | "svg") => {
    await flush();
    const folder = await ipc.pickFolder("Folder for the file");
    if (!folder.ok) { app.fail(folder.error); return; }
    if (!folder.value) return;
    const r = await run({ do: "save", page: page.id, folder: folder.value, title: page.title, format, part: which });
    if (r) app.say(`Written: ${String((r.data as { written: string }).written)}`);
  };
  const picture = async () => {
    await flush();
    const folder = await ipc.pickFolder("Folder for the picture");
    if (!folder.ok) { app.fail(folder.error); return; }
    if (!folder.value) return;
    const data = toPng(page.parts ?? [], which);
    if (!data) { app.fail("The picture could not be made."); return; }
    const r = await ipc.canvasPng(folder.value, page.title, data);
    if (r.ok) app.say(`Written: ${r.value}`); else app.fail(r.error);
  };
  const publish = async () => {
    await flush();
    const r = await run({ do: "publish", page: page.id, site: site.trim(), part: which });
    if (r) app.say("The release is made on this computer. Look at it and send it on the page Storage and sites.");
  };
  const leave = async () => {
    if (!await confirm({ title: owner ? "Delete this page?" : "Leave this page?", yes: owner ? "Delete" : "Leave", danger: true,
      body: owner ? "It is removed from this computer and from every provider. Other members keep the copy on their own computers." : "It is removed from this computer. The other members keep it. To come back you need a code." })) return;
    if (await run({ do: "leave", page: page.id, force: false })) close();
    else if (owner && await confirm({ title: "Delete it here anyway?", yes: "Delete here", danger: true, body: "A provider did not answer, so sealed blocks of this page may stay there." }) && await run({ do: "leave", page: page.id, force: true })) close();
  };
  return (
    <Panel title="Use this page elsewhere">
      <div className="flex flex-wrap items-end gap-3">
        {choices.length > 0 && <Field label={page.kind === "table" ? "View" : "Frame"}><Select value={which} onChange={(e) => setPart(e.target.value)}>
          <option value="">Everything</option>{choices.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </Select></Field>}
        {exportsOf(page.kind).map((x) => <Button key={x.format} onClick={() => void file(x.format)}>{x.label}</Button>)}
        {page.kind === "canvas" && <Button onClick={() => void picture()}>Save as PNG picture</Button>}
        {page.kind === "page" && <Button onClick={() => void markdown()}>Copy as Markdown</Button>}
        <Field label="Name of a site" hint="Small letters, digits and hyphens. The page becomes a public website; later changes stay private until you publish again."><TextInput value={site} maxLength={63} onChange={(e) => setSite(e.target.value)} /></Field>
        <Button disabled={!site.trim()} onClick={() => void publish()}>Make a website of it</Button>
        <Button variant="danger" onClick={() => void leave()}>{owner ? "Delete page" : "Leave page"}</Button>
      </div>
    </Panel>
  );
}
