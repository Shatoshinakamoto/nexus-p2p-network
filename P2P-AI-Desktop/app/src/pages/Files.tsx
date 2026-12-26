/**
 * pages/Files.tsx -- redesign R4, V5 "File changes" of docs/restructure/desktop-visibility-and-redesign.md (Node, Both).
 *
 * Purpose: a git-style timeline of what changed in each project copy this computer's node holds: files created,
 * changed, moved and deleted by workspace tools, folders made, snapshot restores and copy refreshes from the gateway,
 * with lines added and removed. The node keeps it (NODE-SPEC 9.2); a gateway-only computer has no node, so the page
 * says where the gateway's side will be.
 * Trust boundary: every row comes from Rust (core file_history.rs), which asks the node container's loopback with a
 * fixed URL and a pattern-checked copy id, and cleans every string. Paths were written by a model, so they are rendered
 * as React text only (CWE-79); kinds are allow-listed in Rust and map to fixed badge tones here.
 * Above it, components/FileToolRules.tsx sets which folders AI apps may use on this computer.
 * Security: the history is read-only; the filter is local state only and reaches no command (a substring test, never a regex built
 * from input, CWE-1333); the copy id sent back is one the node listed and is checked again in Rust (CWE-20).
 * Automatic refresh is opt-in, 5 s apart, and stops when the page closes (CWE-400). The node keeps no file contents,
 * so there is no diff text here (CWE-200).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts, view.ts and the shared helpers of Gateway.tsx.
 */
import { useCallback, useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { bytesText, localTime, type PageId } from "../view.ts";
import { Badge, Button, Field, Panel, TextInput, cx } from "../components/ui/index.tsx";
import { FileToolRules } from "../components/FileToolRules.tsx";
import { Controls, Stat } from "./Gateway.tsx";

const NO_SETUP = "Open this computer's setup folder on the Setup page first; this page reads that setup's node.";
/** Badge tone and words per kind. */
const KIND: Record<ipc.ChangeRow["kind"], ["ok" | "warn" | "err" | "info" | "accent" | "muted", string]> = {
  created: ["ok", "added"],
  changed: ["info", "changed"],
  deleted: ["err", "deleted"],
  moved: ["accent", "moved"],
  mkdir: ["muted", "new folder"],
  restored: ["warn", "restored"],
  synced: ["muted", "copied from the gateway"],
  other: ["muted", "other"],
};

/** The copy id shortened for a list: prj- and the first 8 hex characters. */
const short = (id: string) => `${id.slice(0, 12)}…`;

/** The Files and history page: the folder rules for AI apps on every computer, then the node's history. */
export function FilesPage({ go }: { go: (p: PageId) => void }) {
  return <><FileToolRules /><History go={go} /></>;
}

/** The history part, by role. `go` opens another page. */
function History({ go }: { go: (p: PageId) => void }) {
  const app = useApp();
  if (!app.dir.trim()) return <Panel title="No setup folder open" note={NO_SETUP} />;
  if (app.role === "gateway") {
    return (
      <Panel title="This computer runs a gateway only" note="File history is kept by the node that holds a project copy. A history of each project's versions on the gateway itself is planned. Until then, Toolkit calls shows every file tool a model ran through this gateway.">
        <div className="flex"><Button onClick={() => go("tools")}>Open Toolkit calls</Button></div>
      </Panel>
    );
  }
  return <NodeFiles />;
}

/** The copies on the left, the selected copy's timeline on the right. */
function NodeFiles() {
  const app = useApp();
  const dir = app.dir.trim();
  const [copies, setCopies] = useState<ipc.FileHistory | null>(null);
  const [pick, setPick] = useState("");
  const [hist, setHist] = useState<ipc.FileHistory | null>(null);
  const [q, setQ] = useState("");
  const [auto, setAuto] = useState(false);

  const load = useCallback(async () => {
    const r = await ipc.fileHistory(dir);
    if (!r.ok) { app.fail(r.error); setAuto(false); return; }
    setCopies(r.value);
    const ids = r.value.copies.map((c) => c.workspace);
    const want = ids.includes(pick) ? pick : ids[0] ?? "";
    if (want !== pick) setPick(want);
    if (want) {
      const h = await ipc.fileHistory(dir, want);
      if (!h.ok) { app.fail(h.error); setAuto(false); return; }
      setHist(h.value);
    } else {
      setHist(null);
    }
  }, [dir, pick]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    if (!auto) return;
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  }, [auto, load]);

  if (!copies) return null;
  if (copies.error) return <Panel title="No file history to show" note={copies.error} />;
  if (copies.copies.length === 0) {
    return (
      <>
        <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
        <Panel title="No project copies with changes yet" note="When the gateway copies a project to this node and a model changes files in it, every change appears here: what was added, changed, moved or deleted, with lines added and removed." />
      </>
    );
  }
  const needle = q.trim().toLowerCase();
  const rows = (hist?.workspace === pick ? hist.changes : []).filter(
    (c) => !needle || c.path.toLowerCase().includes(needle) || c.from.toLowerCase().includes(needle),
  );
  const sum = (k: ipc.ChangeRow["kind"]) => rows.filter((c) => c.kind === k && !c.dir).length;
  const added = rows.reduce((n, c) => n + (c.lines ? c.added : 0), 0);
  const removed = rows.reduce((n, c) => n + (c.lines ? c.removed : 0), 0);
  // Grouped by local day, newest first (the node sends newest first).
  const days: [string, ipc.ChangeRow[]][] = [];
  for (const c of rows) {
    const day = localTime(c.time).slice(0, 10);
    if (days.length === 0 || days[days.length - 1][0] !== day) days.push([day, []]);
    days[days.length - 1][1].push(c);
  }
  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      <div className="flex flex-col gap-4 lg:flex-row">
        <Panel title="Project copies" className="lg:w-64 lg:shrink-0" note="Newest change first.">
          <div className="flex flex-col gap-1" role="list" aria-label="Project copies">
            {copies.copies.map((c) => (
              <button
                key={c.workspace} type="button" role="listitem" aria-current={c.workspace === pick}
                onClick={() => setPick(c.workspace)}
                className={cx("flex cursor-pointer flex-col rounded-lg border px-3 py-2 text-left", c.workspace === pick ? "border-accent bg-accent-soft" : "border-line bg-panel hover:bg-hover")}
              >
                <span className="font-mono text-xs" title={c.workspace}>{short(c.workspace)}</span>
                <span className="text-xs text-muted">{localTime(c.last_time)}</span>
              </button>
            ))}
          </div>
        </Panel>
        <div className="flex min-w-0 flex-1 flex-col gap-4">
          <div className="flex flex-wrap gap-3">
            <Stat label="Files added" value={String(sum("created"))} />
            <Stat label="Files changed" value={String(sum("changed"))} />
            <Stat label="Files deleted" value={String(sum("deleted"))} />
            <Stat label="Lines" value={`+${added} −${removed}`} sub="text files up to 1 MiB" />
          </div>
          <Panel title={`History of ${short(pick)}`} note="What workspace tools and copies from the gateway changed in this copy, newest first. The node keeps only what changed and how much, never the contents.">
            <Field label="Filter" className="max-w-sm"><TextInput value={q} onChange={(e) => setQ(e.target.value)} placeholder="part of a path" /></Field>
            {rows.length === 0 ? (
              <p className="m-0 text-[13px] text-muted">{needle ? "No change matches the filter." : "No changes recorded for this copy."}</p>
            ) : (
              <ol className="m-0 flex list-none flex-col gap-4 p-0" aria-label="File history">
                {days.map(([day, list]) => (
                  <li key={day} className="flex flex-col gap-1">
                    <h3 className="m-0 text-xs font-semibold text-muted">{day}</h3>
                    <ul className="m-0 flex list-none flex-col p-0">
                      {list.map((c, i) => <ChangeLine key={`${c.time}-${i}`} c={c} />)}
                    </ul>
                  </li>
                ))}
              </ol>
            )}
          </Panel>
        </div>
      </div>
    </>
  );
}

/** One change: time, kind, path, lines and size, and what made it. */
function ChangeLine({ c }: { c: ipc.ChangeRow }) {
  const [tone, words] = KIND[c.kind] ?? KIND.other;
  const what = c.kind === "synced"
    ? `version ${c.version}, ${c.files} file(s)`
    : c.kind === "restored"
      ? `${c.files} file(s) put back from a snapshot`
      : "";
  return (
    <li className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-t border-line py-2 text-[13px] first:border-t-0">
      <span className="w-16 shrink-0 text-xs text-muted">{localTime(c.time).slice(11, 16)}</span>
      <Badge round tone={tone}>{words}</Badge>
      <span className="min-w-0 break-all font-mono text-xs">
        {c.kind === "moved" ? <>{c.from} <span className="text-muted">→</span> {c.path}</> : c.path || what}
        {c.dir && c.kind !== "mkdir" ? "/" : ""}
      </span>
      {c.lines && (c.added > 0 || c.removed > 0) && (
        <span className="font-mono text-xs"><span className="text-ok">+{c.added}</span> <span className="text-err">−{c.removed}</span></span>
      )}
      {c.kind === "changed" && <span className="text-xs text-muted">{bytesText(c.bytes_before)} → {bytesText(c.bytes_after)}</span>}
      {c.kind === "created" && !c.dir && <span className="text-xs text-muted">{bytesText(c.bytes_after)}</span>}
      <span className="ml-auto text-xs text-muted">{c.source === "sync" ? "gateway copy" : c.tool ? `by ${c.tool.replace(/_/g, " ")}` : ""}</span>
    </li>
  );
}
