"use client";
// Choosing tools and where they run, and following a run: shared by the Agent runs page and the chat page
// (docs/features/tool-places.md).
//
// Trust boundary: prompts, results, tool names and arguments are untrusted text, shown by React as text (CWE-79). The
// gateway enforces the places at every call (tool_route.go); this file shows what the gateway reports and never claims a
// wall that was not reported (src/lib/places.ts, CWE-451).
// Security: a waiting call is shown with its exact arguments and approved against their SHA-256, so what is approved is
// what was shown (CWE-367). Nothing is approved automatically.
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, fmt, useApi } from "@/lib/client";
import { Badge, Button, Card, ErrorText } from "@/components/ui";
import { PLACES, placeLabel, runOn, wall } from "@/lib/places";

export const W = "/api/workspaces";
type Kit = { name: string; tools: { name: string; access: string; approval: string; agent_runs: boolean; runs_on?: string; description: string }[] };
type Share = { id: string; project_id: string; name: string; runs_in?: string; calls?: number; tools: { name: string; display_name: string; level: string }[] };
export type Run = { id: string; project_id: string; model: string; state: string; steps: number; tool_calls: number; created_at: number; tools_run_on?: string[]; result?: unknown; error?: { code: string }; usage?: { total_tokens: number } };
type Policy = { name: string; display_name?: string; access: string; approval: string; runs_on: string; on: boolean; runs_in?: string };
type Call = { step: number; call: number; tool: string; state?: string; runs_on?: string; code?: string; is_error?: boolean };
type Approval = { id: string; tool: string; arguments: Record<string, unknown>; arguments_sha256: string; expires_at: number };

export const select = "w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 text-sm";
export const ended = (s: string) => ["completed", "failed", "cancelled"].includes(s);
export const tone = (s: string) => (s === "completed" ? "green" : s === "failed" || s === "cancelled" ? "red" : "indigo") as "green" | "red" | "indigo";
const all = () => new Set<string>(PLACES.map((p) => p.id));

/** The place picker: one switch per place, with the number of tools there. */
function Places({ ticked, count, onChange, disabled }: { ticked: ReadonlySet<string>; count?: (id: string) => number; onChange: (t: Set<string>) => void; disabled?: boolean }) {
  return (
    <fieldset className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3" data-testid="places" disabled={disabled}>
      <legend className="mb-1 text-sm text-slate-300">Where may tools run?</legend>
      {PLACES.map((p) => {
        const on = ticked.has(p.id);
        const n = count?.(p.id);
        return (
          <label key={p.id} className={`flex cursor-pointer items-start gap-2 rounded-lg border p-2 text-sm ${on ? "border-indigo-400/60 bg-indigo-500/10" : "border-white/10 opacity-70"}`}>
            <input type="checkbox" checked={on} className="mt-1" onChange={() => { const t = new Set(ticked); if (on) t.delete(p.id); else t.add(p.id); onChange(t); }} />
            <span><strong className="font-medium">{p.label}</strong>{n !== undefined && <span className="text-xs text-slate-400"> ({n} {n === 1 ? "tool" : "tools"})</span>}<span className="block text-xs text-slate-400">{p.text}</span></span>
          </label>
        );
      })}
    </fieldset>
  );
}

const toggle = (s: Set<string>, id: string) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; };
/** The place of a share: only the owner of a share sees its counters. */
const sharePlace = (s: Share) => (s.calls !== undefined ? "mine" : "member");

/**
 * What the user chose: a gateway project, tools, shared tools and places.
 * @param active false loads nothing (a chat page whose tools are not in use asks the gateway nothing).
 * @returns the state for ToolPicker and `use`, the fields of a run request. Only tools whose place is on are in `use`,
 * so a run holds exactly what the page shows.
 */
export function useToolChoice(active: boolean) {
  const projects = useApi<{ data: { id: string; name: string }[] }>(active ? `${W}/projects` : null);
  const kits = useApi<{ data: Kit[]; enabled: boolean }>(active ? `${W}/toolkits` : null);
  const shares = useApi<{ data: Share[] }>(active ? `${W}/shares` : null); // a gateway without tool shares answers 404: then there are none
  const [pid, setProject] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [lent, setLent] = useState<Set<string>>(new Set());
  const [places, setPlaces] = useState<Set<string>>(all());
  const tools = useMemo(() => (kits.data?.data ?? []).flatMap((k) => k.tools.filter((t) => t.agent_runs).map((t) => ({ ...t, kit: k.name }))), [kits.data]);
  const offered = (shares.data?.data ?? []).filter((s) => s.project_id === pid);
  const shown = tools.filter((t) => places.has(t.runs_on ?? "provider"));
  const send = shown.filter((t) => picked.has(t.name)).map((t) => t.name);
  const share = offered.filter((s) => lent.has(s.id) && places.has(sharePlace(s))).map((s) => s.id);
  const on = runOn(places);
  return {
    projects: projects.data?.data ?? [], error: projects.error || kits.error, off: kits.data?.enabled === false,
    pid, setPid: (id: string) => { setProject(id); setLent(new Set()); },
    tools, offered, shown, send, picked, setPicked, lent, setLent, places, setPlaces,
    count: send.length + offered.filter((s) => share.includes(s.id)).reduce((n, s) => n + s.tools.length, 0),
    usedPlaces: new Set([...shown.filter((t) => picked.has(t.name)).map((t) => t.runs_on ?? "provider"), ...offered.filter((s) => share.includes(s.id)).map(sharePlace)]),
    use: { project_id: pid, tools: send, ...(on ? { tools_run_on: on } : {}), ...(share.length ? { tool_shares: share } : {}) },
  };
}
export type ToolChoice = ReturnType<typeof useToolChoice>;

/** The project a run works on. */
export function ProjectSelect({ c, required }: { c: ToolChoice; required?: boolean }) {
  return <select value={c.pid} onChange={(e) => c.setPid(e.target.value)} required={required} className={select}><option value="">Choose</option>{c.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>;
}

/** Places, shared tools and the gateway's tools, each with the place where it runs. */
export function ToolPicker({ c }: { c: ToolChoice }) {
  return (
    <>
      <Places ticked={c.places} count={(id) => c.tools.filter((t) => (t.runs_on ?? "provider") === id).length + c.offered.filter((s) => sharePlace(s) === id).reduce((n, s) => n + s.tools.length, 0)} onChange={c.setPlaces} />
      {c.offered.length > 0 && (
        <fieldset className="space-y-1 text-sm"><legend className="text-slate-300">Shared tools in this project</legend>
          {c.offered.map((s) => {
            const place = sharePlace(s);
            const w = wall(s.runs_in);
            return <label key={s.id} className="flex flex-wrap items-center gap-2"><input type="checkbox" disabled={!c.places.has(place)} checked={c.lent.has(s.id) && c.places.has(place)} onChange={() => c.setLent(toggle(c.lent, s.id))} /> {s.name} ({s.tools.length} {s.tools.length === 1 ? "tool" : "tools"}) <Badge tone="indigo">{placeLabel(place)}</Badge><Badge tone={w.tone}>{w.text}</Badge></label>;
          })}
        </fieldset>
      )}
      <details className="text-sm" open={c.picked.size > 0}>
        <summary className="cursor-pointer text-slate-300">Tools ({c.send.length} chosen)</summary>
        <div className="mt-2 grid max-h-72 gap-1 overflow-auto sm:grid-cols-2">
          {c.shown.map((t) => <label key={t.name} title={t.description} className="flex items-center gap-2"><input type="checkbox" checked={c.picked.has(t.name)} onChange={() => c.setPicked(toggle(c.picked, t.name))} /> <code className="text-xs">{t.name}</code>{t.approval !== "auto" && <Badge tone="amber">asks first</Badge>}<Badge>{placeLabel(t.runs_on)}</Badge></label>)}
          {c.shown.length === 0 && <p className="text-slate-400">No tool runs at the places you left on.</p>}
        </div>
      </details>
    </>
  );
}

/** One run: its state, the places with switches that work while it runs, its tools and calls, and a waiting approval.
 * `answer={false}` leaves the answer out, for a page that shows it itself. `onChanged` is called when the run has ended. */
export function RunDetail({ id, onChanged, answer = true }: { id: string; onChanged: () => void; answer?: boolean }) {
  const base = `${W}/runs/${id}`;
  const [run, setRun] = useState<Run | null>(null);
  const [tools, setTools] = useState<{ policy: Policy[]; calls: Call[] } | null>(null);
  const [approval, setApproval] = useState<Approval | null>(null);
  const [err, setErr] = useState("");
  const [saving, setSaving] = useState(false);
  const done = run ? ended(run.state) : false;

  const pull = useCallback(async () => {
    try {
      const [r, t] = await Promise.all([api<Run>(base), api<{ policy: Policy[]; calls: Call[] }>(`${base}/tools`)]);
      setRun(r); setTools(t);
      setApproval(ended(r.state) ? null : (await api<{ data: Approval[] }>(`${base}/approvals`)).data[0] ?? null);
    } catch (e) { setErr(e instanceof Error ? e.message : "Failed"); }
  }, [base]);
  useEffect(() => {
    void pull();
    if (done) { onChanged(); return; }
    const t = setInterval(() => void pull(), 3000);
    return () => clearInterval(t);
    // onChanged is a new function at every render of the page; only the end of the run matters here.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pull, done]);

  async function send(path: string, body: object) {
    setErr(""); setSaving(true);
    try { await api(`${base}/${path}`, { method: "POST", body }); await pull(); } catch (e) { setErr(e instanceof Error ? e.message : "Failed"); }
    setSaving(false);
  }
  if (!run) return <ErrorText>{err}</ErrorText>;
  const ticked = run.tools_run_on ? new Set(run.tools_run_on) : all();
  return (
    <Card title={`Run with ${run.model}`} right={!done && <Button variant="danger" onClick={() => void send("cancel", {})}>Stop</Button>}>
      <div className="space-y-4" data-testid="run-detail">
        <div className="flex flex-wrap items-center gap-2 text-sm"><Badge tone={tone(run.state)}>{run.state.replaceAll("_", " ")}</Badge><span className="text-xs text-slate-400">{run.steps} steps, {run.tool_calls} tool calls, {fmt(run.usage?.total_tokens ?? 0)} tokens</span>{run.error && <Badge tone="red">{run.error.code.replaceAll("_", " ")}</Badge>}</div>
        <ErrorText>{err}</ErrorText>
        {approval && (
          <div className="space-y-2 rounded-lg border border-amber-400/40 bg-amber-500/10 p-3 text-sm" data-testid="run-approval">
            <p>The model wants to use <code>{approval.tool}</code> <Badge tone="amber">{placeLabel(tools?.policy.find((p) => p.name === approval.tool)?.runs_on)}</Badge></p>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded bg-black/30 p-2 text-xs">{JSON.stringify(approval.arguments, null, 2)}</pre>
            <div className="flex gap-2">
              <Button disabled={saving} onClick={() => void send("approvals", { approval_id: approval.id, decision: "approve", arguments_sha256: approval.arguments_sha256 })}>Allow this call</Button>
              <Button disabled={saving} variant="ghost" onClick={() => void send("approvals", { approval_id: approval.id, decision: "reject" })}>Refuse</Button>
            </div>
          </div>
        )}
        {!done && <Places ticked={ticked} disabled={saving} count={(p) => tools?.policy.filter((t) => t.runs_on === p).length ?? 0} onChange={(t) => void send("places", { tools_run_on: runOn(t) })} />}
        {!done && <p className="text-xs text-slate-500">A change counts from the next call. A call that already runs is not interrupted.</p>}
        {!!tools?.policy.length && (
          <div className="overflow-x-auto"><table className="w-full text-left text-sm" data-testid="run-tools">
            <thead className="text-xs text-slate-400"><tr><th className="py-1">Tool</th><th>Runs on</th><th>Walls</th><th>Asks you</th></tr></thead>
            <tbody>{tools.policy.map((t) => {
              const w = t.access === "peer" ? wall(t.runs_in) : null;
              return <tr key={t.name} className={t.on ? "" : "opacity-50"}><td className="py-1 pr-2"><code className="text-xs">{t.display_name ?? t.name}</code></td><td><Badge tone={t.on ? "indigo" : "red"}>{placeLabel(t.runs_on)}{t.on ? "" : ": off"}</Badge></td><td>{w && <Badge tone={w.tone}>{w.text}</Badge>}</td><td className="text-xs text-slate-400">{t.approval === "required" ? "every call" : t.approval === "auto" ? "no" : t.approval.replaceAll("_", " ")}</td></tr>;
            })}</tbody>
          </table></div>
        )}
        {!!tools?.calls.length && (
          <ol className="space-y-1 text-sm" data-testid="run-calls">{tools.calls.map((c) => <li key={`${c.step}.${c.call}`} className="flex flex-wrap items-center gap-2"><code className="text-xs">{c.tool}</code>{c.runs_on && <Badge tone="indigo">{placeLabel(c.runs_on)}</Badge>}{c.state && <Badge tone={c.is_error || c.code ? "red" : "slate"}>{(c.code ?? c.state).replaceAll("_", " ")}</Badge>}</li>)}</ol>
        )}
        {answer && run.result !== undefined && <div><h3 className="mb-1 text-sm font-semibold">Answer</h3><pre className="whitespace-pre-wrap break-words rounded-lg bg-black/30 p-3 text-sm">{typeof run.result === "string" ? run.result : JSON.stringify(run.result, null, 2)}</pre></div>}
      </div>
    </Card>
  );
}

/** Ids of the assistant messages that a run with tools writes (src/lib/chat-tools.ts). */
export const isRunMessage = (id: string | undefined): id is string => !!id && /^run_[0-9a-f]{32}$/.test(id);

/**
 * The run behind an answer of a chat: open while it works, folded away afterwards.
 * @param waiting the answer is not stored yet. @param onAnswer gets the stored answer. @param onError gets a message.
 * Security: the answer that is shown is the one the server read from the gateway and stored, not one put together here.
 */
export function ChatRun({ id, waiting, onAnswer, onError }: { id: string; waiting: boolean; onAnswer: (content: string) => void; onError: (message: string) => void }) {
  const [open, setOpen] = useState(false);
  async function collect() {
    try {
      const r = await api<{ done: boolean; content: string | null }>(`/api/ui/chat/tools/${id}`, { method: "POST", body: {} });
      if (r.done) onAnswer(r.content ?? "");
    } catch (e) { onError(e instanceof Error ? e.message : "Failed"); }
  }
  // A chat that is opened again may hold a run that ended meanwhile, or one the gateway has already removed.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { if (waiting) void collect(); }, [id]);
  if (waiting) return <RunDetail id={id} answer={false} onChanged={() => void collect()} />;
  return (
    <details className="mt-1 text-xs text-slate-500" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer">Tools of this answer and where they ran</summary>
      {open && <RunDetail id={id} answer={false} onChanged={() => undefined} />}
    </details>
  );
}
