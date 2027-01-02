"use client";
// Agent runs: start a run of a model with tools, choose BEFORE the run where its tools may run, change that choice WHILE
// it works, and see for every tool and every call where it runs (docs/features/tool-places.md). The pickers and the view
// of a run are in src/components/agent-tools.tsx, which the chat page uses too; its header holds the security notes.
import { useState } from "react";
import { api, useApi } from "@/lib/client";
import { ProjectSelect, RunDetail, ToolPicker, W, select, tone, useToolChoice, type Run } from "@/components/agent-tools";
import { Badge, Button, Card, ErrorText, Field } from "@/components/ui";

export default function RunsPage() {
  const models = useApi<{ models: { tag: string; name: string }[] }>("/api/models");
  const c = useToolChoice(true);
  const { pid } = c;
  const [model, setModel] = useState("");
  const [task, setTask] = useState("");
  const [open, setOpen] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const runs = useApi<{ data: Run[] }>(pid ? `${W}/runs?project_id=${pid}` : null);

  async function start() {
    setBusy(true); setError("");
    try {
      const r = await api<Run>(`${W}/runs`, { method: "POST", body: { ...c.use, model, messages: [{ role: "user", content: task }] } });
      setOpen(r.id);
      await runs.reload();
    } catch (e) { setError(e instanceof Error ? e.message : "Failed"); }
    setBusy(false);
  }

  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4">
      <h1 className="text-xl font-semibold">Agent runs</h1>
      <p className="text-sm text-slate-400">A model works on your project with tools. You choose which computers may run those tools, before the run and while it works. The gateway refuses every other place, whatever the model asks for.</p>
      <ErrorText>{error || c.error}</ErrorText>
      {c.off && <p className="text-sm text-amber-300">Tools are switched off on this gateway. Runs work without tools.</p>}

      <Card title="Start a run">
        <form className="space-y-3" data-testid="run-start" onSubmit={(e) => { e.preventDefault(); void start(); }}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Project"><ProjectSelect c={{ ...c, setPid: (id) => { c.setPid(id); setOpen(""); } }} required /></Field>
            <Field label="Model"><select value={model} onChange={(e) => setModel(e.target.value)} required className={select}><option value="">Choose</option>{(models.data?.models ?? []).map((m) => <option key={m.tag} value={m.tag}>{m.name}</option>)}</select></Field>
          </div>
          <Field label="Task"><textarea value={task} onChange={(e) => setTask(e.target.value)} rows={3} required maxLength={20000} className={select} /></Field>
          <ToolPicker c={c} />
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
