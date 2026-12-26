"use client";
// Agent runs: start a run of a model with tools, choose BEFORE the run where its tools may run, change that choice WHILE
// it works, and see for every tool and every call where it runs (docs/features/tool-places.md).
//
// Trust boundary: prompts, results, tool names and arguments are untrusted text, shown by React as text (CWE-79). The
// gateway enforces the places at every call (tool_route.go); this page shows what the gateway reports and never claims a
// wall that was not reported (src/lib/places.ts, CWE-451).
// Security: a waiting call is shown with its exact arguments and approved against their SHA-256, so what is approved is
// what was shown (CWE-367). Nothing is approved automatically.
import { useCallback, useEffect, useMemo, useState } from "react";
import { api, fmt, useApi } from "@/lib/client";
import { Badge, Button, Card, ErrorText, Field } from "@/components/ui";
import { PLACES, placeLabel, runOn, wall } from "@/lib/places";

const W = "/api/workspaces";
type Kit = { name: string; tools: { name: string; access: string; approval: string; agent_runs: boolean; runs_on?: string; description: string }[] };
type Share = { id: string; project_id: string; name: string; runs_in?: string; calls?: number; tools: { name: string; display_name: string; level: string }[] };
type Run = { id: string; project_id: string; model: string; state: string; steps: number; tool_calls: number; created_at: number; tools_run_on?: string[]; result?: unknown; error?: { code: string }; usage?: { total_tokens: number } };
type Policy = { name: string; display_name?: string; access: string; approval: string; runs_on: string; on: boolean; runs_in?: string };
type Call = { step: number; call: number; tool: string; state?: string; runs_on?: string; code?: string; is_error?: boolean };
type Approval = { id: string; tool: string; arguments: Record<string, unknown>; arguments_sha256: string; expires_at: number };

const select = "w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 text-sm";
const ended = (s: string) => ["completed", "failed", "cancelled"].includes(s);
const tone = (s: string) => (s === "completed" ? "green" : s === "failed" || s === "cancelled" ? "red" : "indigo") as "green" | "red" | "indigo";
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

export default function RunsPage() {
  const projects = useApi<{ data: { id: string; name: string }[] }>(`${W}/projects`);
  const models = useApi<{ models: { tag: string; name: string }[] }>("/api/models");
  const kits = useApi<{ data: Kit[]; enabled: boolean }>(`${W}/toolkits`);
  const shares = useApi<{ data: Share[] }>(`${W}/shares`); // a gateway without tool shares answers 404: then there are none
  const [pid, setPid] = useState("");
  const [model, setModel] = useState("");
  const [task, setTask] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [lent, setLent] = useState<Set<string>>(new Set());
  const [places, setPlaces] = useState<Set<string>>(all());
  const [open, setOpen] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const runs = useApi<{ data: Run[] }>(pid ? `${W}/runs?project_id=${pid}` : null);

  const tools = useMemo(() => (kits.data?.data ?? []).flatMap((k) => k.tools.filter((t) => t.agent_runs).map((t) => ({ ...t, kit: k.name }))), [kits.data]);
  const mine = (shares.data?.data ?? []).filter((s) => s.project_id === pid);
  const shown = tools.filter((t) => places.has(t.runs_on ?? "provider"));
  // Only tools of a place that is on are sent, so the run holds exactly what the page shows.
  const send = shown.filter((t) => picked.has(t.name)).map((t) => t.name);
  const toggle = (s: Set<string>, id: string) => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n; };

  async function start() {
    setBusy(true); setError("");
    const on = runOn(places);
    const share = mine.filter((s) => lent.has(s.id)).map((s) => s.id);
    try {
      const r = await api<Run>(`${W}/runs`, { method: "POST", body: { project_id: pid, model, messages: [{ role: "user", content: task }], tools: send, ...(on ? { tools_run_on: on } : {}), ...(share.length ? { tool_shares: share } : {}) } });
      setOpen(r.id);
      await runs.reload();
    } catch (e) { setError(e instanceof Error ? e.message : "Failed"); }
    setBusy(false);
  }

  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4">
      <h1 className="text-xl font-semibold">Agent runs</h1>
      <p className="text-sm text-slate-400">A model works on your project with tools. You choose which computers may run those tools, before the run and while it works. The gateway refuses every other place, whatever the model asks for.</p>
      <ErrorText>{error || projects.error || kits.error}</ErrorText>
      {kits.data?.enabled === false && <p className="text-sm text-amber-300">Tools are switched off on this gateway. Runs work without tools.</p>}

      <Card title="Start a run">
        <form className="space-y-3" data-testid="run-start" onSubmit={(e) => { e.preventDefault(); void start(); }}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Project"><select value={pid} onChange={(e) => { setPid(e.target.value); setOpen(""); setLent(new Set()); }} required className={select}><option value="">Choose</option>{(projects.data?.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></Field>
            <Field label="Model"><select value={model} onChange={(e) => setModel(e.target.value)} required className={select}><option value="">Choose</option>{(models.data?.models ?? []).map((m) => <option key={m.tag} value={m.tag}>{m.name}</option>)}</select></Field>
          </div>
          <Field label="Task"><textarea value={task} onChange={(e) => setTask(e.target.value)} rows={3} required maxLength={20000} className={select} /></Field>
          <Places ticked={places} count={(id) => tools.filter((t) => (t.runs_on ?? "provider") === id).length + (id === "mine" || id === "member" ? mine.filter((s) => (s.calls !== undefined) === (id === "mine")).reduce((n, s) => n + s.tools.length, 0) : 0)} onChange={setPlaces} />
          {mine.length > 0 && (
            <fieldset className="space-y-1 text-sm"><legend className="text-slate-300">Shared tools in this project</legend>
              {mine.map((s) => {
                const place = s.calls !== undefined ? "mine" : "member"; // only the owner of a share sees its counters
                const w = wall(s.runs_in);
                return <label key={s.id} className="flex flex-wrap items-center gap-2"><input type="checkbox" disabled={!places.has(place)} checked={lent.has(s.id) && places.has(place)} onChange={() => setLent(toggle(lent, s.id))} /> {s.name} ({s.tools.length} {s.tools.length === 1 ? "tool" : "tools"}) <Badge tone="indigo">{placeLabel(place)}</Badge><Badge tone={w.tone}>{w.text}</Badge></label>;
              })}
            </fieldset>
          )}
          <details className="text-sm" open={picked.size > 0}>
            <summary className="cursor-pointer text-slate-300">Tools ({send.length} chosen)</summary>
            <div className="mt-2 grid max-h-72 gap-1 overflow-auto sm:grid-cols-2">
              {shown.map((t) => <label key={t.name} title={t.description} className="flex items-center gap-2"><input type="checkbox" checked={picked.has(t.name)} onChange={() => setPicked(toggle(picked, t.name))} /> <code className="text-xs">{t.name}</code>{t.approval !== "auto" && <Badge tone="amber">asks first</Badge>}<Badge>{placeLabel(t.runs_on)}</Badge></label>)}
              {shown.length === 0 && <p className="text-slate-400">No tool runs at the places you left on.</p>}
            </div>
          </details>
          <Button type="submit" disabled={busy}>{busy ? "Starting" : "Start the run"}</Button>
        </form>
      </Card>

      {pid && (
        <Card title="Runs of this project">
          <ErrorText>{runs.error}</ErrorText>
          {runs.data?.data.length === 0 && <p className="text-sm text-slate-400">None yet.</p>}
          <ul className="space-y-1">
            {(runs.data?.data ?? []).map((r) => (
              <li key={r.id}><button type="button" aria-expanded={open === r.id} className={`flex w-full flex-wrap items-center gap-2 rounded-lg px-2 py-2 text-left text-sm hover:bg-white/5 ${open === r.id ? "bg-white/5" : ""}`} onClick={() => setOpen(open === r.id ? "" : r.id)}>
                <span>{r.model}</span><Badge tone={tone(r.state)}>{r.state.replaceAll("_", " ")}</Badge><span className="text-xs text-slate-400">{new Date(r.created_at * 1000).toLocaleString()}, {r.tool_calls} tool calls</span>
              </button></li>
            ))}
          </ul>
        </Card>
      )}
      {open && <RunDetail key={open} id={open} onChanged={() => void runs.reload()} />}
    </div>
  );
}

/** One run: its state, the places with switches that work while it runs, its tools and calls, and a waiting approval. */
function RunDetail({ id, onChanged }: { id: string; onChanged: () => void }) {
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
        {run.result !== undefined && <div><h3 className="mb-1 text-sm font-semibold">Answer</h3><pre className="whitespace-pre-wrap break-words rounded-lg bg-black/30 p-3 text-sm">{typeof run.result === "string" ? run.result : JSON.stringify(run.result, null, 2)}</pre></div>}
      </div>
    </Card>
  );
}
