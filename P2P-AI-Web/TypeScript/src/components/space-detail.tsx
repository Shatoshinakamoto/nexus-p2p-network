"use client";
// One open workspace: run commands, move files, read logs, open the web preview, pause, extend, snapshot and close.
//
// Trust boundary: output, file names and logs are written by whatever runs in the workspace. They are shown as text by
// React (CWE-79). A preview address is opened only when it is http(s) (CWE-79, script links) and without a link back to
// this page (rel="noopener noreferrer", CWE-1022). Files are downloads, never pages (src/lib/workspaces.ts).
// Dependencies: the shared UI kit and API helper.
import { useCallback, useEffect, useRef, useState } from "react";
import { api, fmtBytes, putFile } from "@/lib/client";
import { Badge, Bar, Button, Card, ErrorText, Field, Input } from "@/components/ui";

export type Space = {
  id: string; kind: string; title: string; provider: string; state: string; source: string; created_at: number; expires_at: number;
  activity?: string; isolation?: string; network?: string; main?: string; services?: string[]; memory_mb?: number; disk_mb?: number; disk_used_bytes?: number; cpus?: number;
  error?: { code: string; message: string };
};
type Entry = { name: string; type: string; size: number };
type Exec = { output?: string; exit_code?: number; truncated?: boolean; timed_out?: boolean; started?: boolean; name?: string; log?: string; duration_ms?: number; vm?: { result?: string; exit_code?: number; console?: string } };
type Line = { id: number; command: string; where: string; res?: Exec; error?: string };

const select = "rounded-lg border border-white/10 bg-black/30 px-2 py-2 text-sm";
const MAX_LINES = 50; // commands kept on the page
const VM_WORDS: Record<string, string> = { exit: "the kernel ran the command", panic: "the kernel panicked", timeout: "time was up", no_boot: "the kernel did not start", unknown: "ended without a result" };

/** What a command's result says in one badge. */
export function verdict(r: Exec): { text: string; tone: "green" | "red" | "amber" | "indigo" } {
  if (r.started) return { text: "runs in the background", tone: "indigo" };
  if (r.vm && r.vm.result !== "exit") return { text: VM_WORDS[r.vm.result ?? "unknown"] ?? VM_WORDS.unknown, tone: "red" };
  if (r.timed_out) return { text: "time was up", tone: "amber" };
  const code = r.vm?.exit_code ?? r.exit_code;
  return code === 0 ? { text: "ok", tone: "green" } : { text: `exit ${code ?? "unknown"}`, tone: "red" };
}

/** The address when it is a web address, else "" (a script or data link is never opened, CWE-79). */
export function webAddress(u: unknown): string {
  try { const x = new URL(String(u)); return x.protocol === "https:" || x.protocol === "http:" ? x.href : ""; } catch { return ""; }
}

const join = (dir: string, name: string) => (dir ? `${dir}/${name}` : name);

export function SpaceDetail({ space, onChanged, onClosed }: { space: Space; onChanged: () => void; onClosed: () => void }) {
  const base = `/api/workspaces/spaces/${space.id}`;
  const [s, setS] = useState(space);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const live = space.state === "open";

  const pull = useCallback(async () => {
    try { setS(await api<Space>(base)); } catch (e) { setErr(e instanceof Error ? e.message : "Failed"); }
  }, [base]);
  useEffect(() => { if (live) void pull(); }, [live, pull]);

  /** Runs one action and shows its failure; the page stays as it was when it fails. */
  const act = useCallback(async (f: () => Promise<unknown>, done = "") => {
    setErr(""); setNote("");
    try { await f(); setNote(done); } catch (e) { setErr(e instanceof Error ? e.message : "Failed"); }
  }, []);
  const post = (what: string, body: object, done = "") => act(async () => { const r = await api<Space>(`${base}/${what}`, { method: "POST", body }); if (what !== "snapshot") setS(r); onChanged(); }, done);
  const close = () => {
    if (!window.confirm("Close this workspace? Its files are deleted. Take a snapshot or download them first if you need them.")) return;
    void act(async () => { await api(base, { method: "DELETE" }); onClosed(); });
  };

  return (
    <Card title={space.title || space.source || "Workspace"} right={<Button variant="danger" onClick={close}>Close</Button>}>
      <div className="space-y-4">
        <ErrorText>{err}</ErrorText>
        {note && <p role="status" className="text-sm text-emerald-300">{note}</p>}
        {space.state === "starting" && <p className="text-sm text-slate-300">The provider is getting it ready. A large image can take a few minutes.</p>}
        {live && (
          <>
            <div className="flex flex-wrap items-center gap-2 text-sm" data-testid="space-facts">
              <Badge tone="green">{s.isolation === "vm" || space.kind === "vm" ? "virtual machine" : s.isolation === "gvisor" ? "gVisor" : "container"}</Badge>
              <Badge>{s.network === "private" ? "private network only" : "no network"}</Badge>
              <span className="text-xs text-slate-400">{s.memory_mb} MB memory, {s.cpus} CPU</span>
              {s.activity === "paused"
                ? <Button variant="ghost" onClick={() => void post("resume", {})}>Resume</Button>
                : <Button variant="ghost" onClick={() => void post("pause", {})}>Pause</Button>}
              <Button variant="ghost" onClick={() => void post("renew", { ttl_s: 4 * 3600 }, "It now ends four hours from now, or sooner if the provider's limit is lower.")}>Four more hours</Button>
              {space.kind !== "compose" && <Button variant="ghost" onClick={() => void post("snapshot", {}, "Snapshot kept. Start a new workspace from it at any time.")}>Snapshot</Button>}
            </div>
            {!!s.disk_mb && <Bar label={`Storage: ${fmtBytes(s.disk_used_bytes ?? 0)} of ${s.disk_mb} MB`} value={s.disk_used_bytes ?? 0} max={s.disk_mb * 1048576} />}
            <Commands base={base} space={s} onRan={pull} />
            <Files base={base} act={act} />
            {s.network === "private" && <Preview base={base} services={s.services ?? []} act={act} />}
            <Logs base={base} services={s.services ?? []} act={act} />
          </>
        )}
      </div>
    </Card>
  );
}

/** Command box with its history. Each line runs in the workspace's own shell. */
function Commands({ base, space, onRan }: { base: string; space: Space; onRan: () => void }) {
  const [cmd, setCmd] = useState("");
  const [service, setService] = useState("");
  const [back, setBack] = useState(false);
  const [minutes, setMinutes] = useState(5);
  const [vm, setVm] = useState(space.kind === "vm");
  const [kernel, setKernel] = useState("");
  const [params, setParams] = useState("");
  const [lines, setLines] = useState<Line[]>([]);
  const next = useRef(1);
  const services = space.services ?? [];

  async function run() {
    const id = next.current++;
    const command = cmd;
    const guest = space.kind === "vm" && vm;
    setLines((l) => [{ id, command, where: guest ? "guest kernel" : service || space.main || "" }, ...l].slice(0, MAX_LINES));
    setCmd("");
    const body: Record<string, unknown> = { command, timeout_s: minutes * 60 };
    if (service) body.service = service;
    if (back && !guest) body.background = `job${id}-${Date.now().toString(36)}`;
    if (guest) body.vm = { ...(kernel.trim() ? { kernel: kernel.trim() } : {}), ...(params.trim() ? { params: params.trim().split(/\s+/) } : {}) };
    let part: Partial<Line>;
    try { part = { res: await api<Exec>(`${base}/exec`, { method: "POST", body }) }; } catch (e) { part = { error: e instanceof Error ? e.message : "Failed" }; }
    setLines((l) => l.map((x) => (x.id === id ? { ...x, ...part } : x)));
    onRan();
  }

  return (
    <section className="space-y-2" aria-label="Commands">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); void run(); }}>
        <div className="min-w-60 flex-1"><Field label="Command"><Input className="font-mono" value={cmd} onChange={(e) => setCmd(e.target.value)} placeholder="npm test" autoComplete="off" spellCheck={false} required /></Field></div>
        {services.length > 1 && <select aria-label="Service" value={service} onChange={(e) => setService(e.target.value)} className={select}><option value="">{space.main || "main service"}</option>{services.filter((x) => x !== space.main).map((x) => <option key={x} value={x}>{x}</option>)}</select>}
        <select aria-label="Time limit" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} className={select}>{[1, 5, 15, 30].map((m) => <option key={m} value={m}>{m} min</option>)}</select>
        <Button type="submit">Run</Button>
      </form>
      <div className="flex flex-wrap items-center gap-4 text-sm">
        {!(space.kind === "vm" && vm) && <label className="flex items-center gap-2"><input type="checkbox" checked={back} onChange={(e) => setBack(e.target.checked)} /> Keep running in the background (for a server)</label>}
        {space.kind === "vm" && <label className="flex items-center gap-2"><input type="checkbox" checked={vm} onChange={(e) => setVm(e.target.checked)} /> Run under a guest kernel</label>}
      </div>
      {space.kind === "vm" && vm && (
        <div className="grid gap-2 sm:grid-cols-2">
          <Field label="Kernel file" hint="A bzImage in the workspace. Empty: the kernel that comes with it."><Input value={kernel} onChange={(e) => setKernel(e.target.value)} placeholder="linux/arch/x86/boot/bzImage" /></Field>
          <Field label="Kernel parameters" hint="For example: kasan=on panic_on_warn=1"><Input value={params} onChange={(e) => setParams(e.target.value)} /></Field>
        </div>
      )}
      <ul className="space-y-2" data-testid="space-output">
        {lines.map((l) => {
          const v = l.res && verdict(l.res);
          return (
            <li key={l.id} className="rounded-lg border border-white/10 bg-black/30 p-2 text-xs">
              <div className="flex flex-wrap items-center gap-2"><code className="break-all text-slate-200">$ {l.command}</code>{l.where && <Badge>{l.where}</Badge>}{v ? <Badge tone={v.tone}>{v.text}</Badge> : l.error ? <Badge tone="red">{l.error}</Badge> : <Badge tone="indigo">running</Badge>}</div>
              {l.res?.output && <pre className="mt-1 max-h-80 overflow-auto whitespace-pre-wrap break-words text-slate-300">{l.res.output}</pre>}
              {l.res?.truncated && <p className="text-amber-300">The output was longer; only a part is shown.</p>}
              {l.res?.log && <p className="text-slate-400">Its output goes to {l.res.log} in the files below.</p>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

type Act = (f: () => Promise<unknown>, done?: string) => Promise<void>;

/** File browser: open folders, upload a file or a packed project, download and delete. */
function Files({ base, act }: { base: string; act: Act }) {
  const [dir, setDir] = useState("");
  const [data, setData] = useState<{ data: Entry[]; truncated: boolean } | null>(null);
  const [busy, setBusy] = useState("");
  const q = (p: string) => encodeURIComponent(p);

  const load = useCallback((d: string) => act(async () => {
    setData(await api(`${base}/files${d ? `?path=${encodeURIComponent(d)}` : ""}`));
    setDir(d);
  }), [act, base]);
  useEffect(() => { void load(""); }, [load]);

  async function upload(f: File | undefined, unpack: boolean) {
    if (!f) return;
    const n = f.name.toLowerCase();
    const format = n.endsWith(".zip") ? "zip" : n.endsWith(".tar") ? "tar" : "tar.gz";
    setBusy(f.name);
    await act(async () => {
      await putFile(unpack ? `${base}/archive?path=${q(dir || ".")}&format=${format}` : `${base}/file?path=${q(join(dir, f.name))}`, f);
      await load(dir);
    }, unpack ? `${f.name} is unpacked.` : `${f.name} is uploaded.`);
    setBusy("");
  }
  const pick = "cursor-pointer rounded-lg bg-white/5 px-3 py-1.5 text-sm font-medium hover:bg-white/10 focus-within:ring-1 focus-within:ring-indigo-400";
  const up = dir.includes("/") ? dir.slice(0, dir.lastIndexOf("/")) : "";

  return (
    <section className="space-y-2" aria-label="Files">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold">Files</h3>
        <code className="text-xs text-slate-400">/workspace{dir ? `/${dir}` : ""}</code>
        {dir && <Button variant="ghost" onClick={() => void load(up)}>Up</Button>}
        <Button variant="ghost" onClick={() => void load(dir)}>Refresh</Button>
        <label className={pick}>Upload a file<input type="file" className="sr-only" disabled={!!busy} onChange={(e) => { void upload(e.target.files?.[0], false); e.target.value = ""; }} /></label>
        <label className={pick}>Upload a project (.zip, .tar.gz)<input type="file" accept=".zip,.tar,.gz,.tgz" className="sr-only" disabled={!!busy} onChange={(e) => { void upload(e.target.files?.[0], true); e.target.value = ""; }} /></label>
        <a className="text-sm text-indigo-300 hover:underline" href={`${base}/archive${dir ? `?path=${q(dir)}` : ""}`} download>Download this folder</a>
        {busy && <Badge tone="indigo">sending {busy}</Badge>}
      </div>
      <ul className="max-h-72 overflow-auto rounded-lg border border-white/10 text-sm" data-testid="space-files">
        {(data?.data ?? []).map((f) => (
          <li key={f.name} className="flex items-center justify-between gap-2 px-2 py-1 hover:bg-white/5">
            {f.type === "folder"
              ? <button type="button" className="break-all text-left text-indigo-300 hover:underline" onClick={() => void load(join(dir, f.name))}>{f.name}/</button>
              : <span className="break-all">{f.name}</span>}
            <span className="flex shrink-0 items-center gap-3 text-xs text-slate-400">
              {f.type === "file" && <>{fmtBytes(f.size)} <a className="text-indigo-300 hover:underline" href={`${base}/file?path=${q(join(dir, f.name))}`} download>Download</a></>}
              <button type="button" className="hover:text-red-300" aria-label={`Delete ${f.name}`} onClick={() => { if (window.confirm(`Delete ${f.name}?`)) void act(async () => { await api(`${base}/file?path=${q(join(dir, f.name))}`, { method: "DELETE" }); await load(dir); }); }}>Delete</button>
            </span>
          </li>
        ))}
        {data && data.data.length === 0 && <li className="px-2 py-2 text-slate-400">Empty.</li>}
      </ul>
      {data?.truncated && <p className="text-xs text-amber-300">This folder holds more than is shown.</p>}
    </section>
  );
}

/** Makes a one-time preview address for a port of the workspace. */
function Preview({ base, services, act }: { base: string; services: string[]; act: Act }) {
  const [port, setPort] = useState("3000");
  const [service, setService] = useState("");
  const [url, setUrl] = useState("");
  return (
    <section className="space-y-2" aria-label="Web preview">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => {
        e.preventDefault(); setUrl("");
        void act(async () => {
          const r = await api<{ url: string }>(`${base}/preview`, { method: "POST", body: { port: Number(port), ...(service ? { service } : {}) } });
          setUrl(webAddress(r.url));
        });
      }}>
        <Field label="Web preview: port of your service"><Input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} required /></Field>
        {services.length > 1 && <select aria-label="Preview service" value={service} onChange={(e) => setService(e.target.value)} className={select}><option value="">main service</option>{services.map((x) => <option key={x} value={x}>{x}</option>)}</select>}
        <Button type="submit" variant="ghost">Make a link</Button>
        {url && <a href={url} target="_blank" rel="noopener noreferrer" onClick={() => setTimeout(() => setUrl(""), 0)} className="rounded-lg bg-indigo-500 px-3 py-1.5 text-sm font-medium text-white hover:bg-indigo-400">Open the page</a>}
      </form>
      <p className="text-xs text-slate-500">The link works once and only in the browser that opens it. The service must listen on 0.0.0.0 in the workspace. Nothing of the provider&apos;s computer is opened to the internet.</p>
    </section>
  );
}

function Logs({ base, services, act }: { base: string; services: string[]; act: Act }) {
  const [service, setService] = useState("");
  const [text, setText] = useState<string | null>(null);
  return (
    <section className="space-y-2" aria-label="Logs">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="ghost" onClick={() => void act(async () => setText((await api<{ output: string }>(`${base}/logs${service ? `?service=${encodeURIComponent(service)}` : ""}`)).output))}>Show logs</Button>
        {services.length > 1 && <select aria-label="Logs of" value={service} onChange={(e) => setService(e.target.value)} className={select}><option value="">main service</option>{services.map((x) => <option key={x} value={x}>{x}</option>)}</select>}
      </div>
      {text !== null && <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-black/30 p-2 text-xs text-slate-300">{text || "No output yet."}</pre>}
    </section>
  );
}
