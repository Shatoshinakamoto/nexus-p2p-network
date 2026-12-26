/**
 * components/FileToolRules.tsx -- the folder rules of the file tool on the page "Files and history"
 * (rows P2P-NEXT-FS-01 and FS-04).
 *
 * Purpose: the person chooses which folders an AI app may use through P2P-AI Desktop, and how: read, add new files,
 * read and change, or no access. The page also gives the text that an AI app needs to start the tool, and lists the
 * last calls.
 * Trust boundary: every value goes to Rust (core files_mcp.rs), which checks it and applies the rules; this page
 * protects nothing by itself. Paths in the list of calls were written by an AI app, so they are rendered as React text
 * only (CWE-79).
 * Security: nothing is allowed until the person adds a folder with the system's own folder picker and turns the tool
 * on. A new folder starts with "Read only" (least privilege, NIST AC-6).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts and view.ts.
 */
import { useCallback, useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { localTime } from "../view.ts";
import { Badge, Button, Checkbox, Notice, Panel, Select } from "./ui/index.tsx";

/** The choices per folder, in words. Running programs is not offered, because the tool runs none. */
const MODES: [ipc.FolderRule["mode"], string][] = [
  ["read_only", "Read only"],
  ["read_write", "Read and change"],
  ["write_only", "Only add new files"],
  ["denied", "No access"],
];

/** The switch, the folders, the text for AI apps and the last calls. */
export function FileToolRules() {
  const app = useApp();
  const [tool, setTool] = useState<ipc.FileTool | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const r = await ipc.fileTool();
    if (r.ok) setTool(r.value); else app.fail(r.error);
  }, []);
  useEffect(() => { void load(); }, [load]);
  if (!tool) return null;
  const { enabled, rules } = tool.settings;

  /** Saves at once. When Rust refuses, the page keeps what is saved. */
  const save = async (settings: ipc.FileToolSettings) => {
    setBusy(true);
    const r = await ipc.fileToolSave(settings);
    setBusy(false);
    if (r.ok) setTool({ ...tool, settings: r.value, error: null }); else app.fail(r.error);
  };
  const change = (i: number, part: Partial<ipc.FolderRule>) =>
    save({ enabled, rules: rules.map((r, n) => (n === i ? { ...r, ...part } : r)) });
  const add = async () => {
    const r = await ipc.pickFolder("Choose a folder for AI apps");
    if (!r.ok) { app.fail(r.error); return; }
    if (r.value === null) return;
    await save({ enabled, rules: [...rules, { path: r.value, recursive: true, mode: "read_only", allow_hidden: false, max_file_bytes: 4194304 }] });
  };
  const text = JSON.stringify({ mcpServers: { "p2p-ai-files": { command: tool.command, args: tool.args } } }, null, 2);
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); app.say("Copied. Paste it into the MCP settings of your AI app."); }
    catch { app.fail("The clipboard could not be used; select the text and copy it by hand."); }
  };

  return (
    <Panel
      title="Folders for AI apps"
      note="AI apps such as Claude Code or Cursor can work with files on this computer through P2P-AI Desktop. They get only the folders in this list. The tool can't delete files or run programs."
    >
      {tool.error && <Notice kind="error" text={`${tool.error}. AI apps get no files until you save new rules here.`} onClose={() => setTool({ ...tool, error: null })} />}
      <Checkbox label="Let AI apps use these folders" checked={enabled} disabled={busy} onChange={(on) => void save({ enabled: on, rules })} />
      {rules.length === 0 ? (
        <p className="m-0 text-[13px] text-muted">No folder is allowed yet.</p>
      ) : (
        <ul className="m-0 flex list-none flex-col p-0" aria-label="Folders for AI apps">
          {rules.map((r, i) => (
            <li key={r.path} className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line py-2 first:border-t-0">
              <span className="min-w-48 flex-1 break-all font-mono text-xs">{r.path}</span>
              <span className="w-44">
                <Select
                  aria-label={`Access to ${r.path}`} value={r.mode} disabled={busy}
                  onChange={(e) => void change(i, { mode: e.target.value as ipc.FolderRule["mode"] })}
                >
                  {MODES.map(([v, words]) => <option key={v} value={v}>{words}</option>)}
                </Select>
              </span>
              <Checkbox label="Subfolders" checked={r.recursive} disabled={busy} onChange={(recursive) => void change(i, { recursive })} />
              <Checkbox label="Hidden files" hint="Names that start with a dot often hold settings and keys. Places that are known to hold keys, such as .ssh and .env, stay closed." checked={r.allow_hidden} disabled={busy} onChange={(allow_hidden) => void change(i, { allow_hidden })} />
              <Button aria-label={`Remove ${r.path}`} disabled={busy} onClick={() => void save({ enabled, rules: rules.filter((_, n) => n !== i) })}>Remove</Button>
            </li>
          ))}
        </ul>
      )}
      <div className="flex"><Button disabled={busy} onClick={() => void add()}>Add folder…</Button></div>
      <details>
        <summary className="cursor-pointer text-[13px] font-medium">Connect an AI app</summary>
        <p className="text-[13px] text-muted">Add this to the MCP settings of the app. Remove its other file tool, or the app can go around these rules.</p>
        <pre className="overflow-x-auto rounded-lg bg-well p-3 font-mono text-xs" aria-label="MCP settings">{text}</pre>
        <Button onClick={() => void copy()}>Copy</Button>
      </details>
      <details>
        <summary className="cursor-pointer text-[13px] font-medium">Last calls ({tool.calls.length})</summary>
        <div className="flex justify-end"><Button onClick={() => void load()}>Refresh</Button></div>
        {tool.calls.length === 0 && <p className="text-[13px] text-muted">No AI app has used the tool yet.</p>}
        <ul className="m-0 flex list-none flex-col p-0" aria-label="Last calls">
          {tool.calls.map((c, i) => (
            <li key={i} className="flex flex-wrap items-baseline gap-x-3 border-t border-line py-2 text-[13px] first:border-t-0">
              <span className="text-xs text-muted">{localTime(c.time)}</span>
              <Badge round tone={c.result === "done" ? "ok" : "warn"}>{c.result === "done" ? "done" : "refused"}</Badge>
              <span>{c.tool.replace(/_/g, " ")}</span>
              <span className="min-w-0 break-all font-mono text-xs">{c.path}</span>
              {c.result !== "done" && <span className="text-xs text-muted">{c.result}</span>}
            </li>
          ))}
        </ul>
      </details>
    </Panel>
  );
}
