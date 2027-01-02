"use client";
// ChatGPT/Claude-style chat: conversation list grouped by project, model + project pickers, SSE streaming with
// pipeline stage progress, ETA, logs and a compression/cluster summary per answer. With "Tools" on, a message starts a
// run with tools, whose places, calls and approvals are shown in the chat (docs/features/tool-places.md).
import { useEffect, useRef, useState, useCallback } from "react";
import { Plus, Send, Square, Trash2, Wrench } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { api, setCsrf, useApi, fmt, fmtBytes } from "@/lib/client";
import { useMe } from "@/components/session";
import { ChatRun, ProjectSelect, ToolPicker, isRunMessage, useToolChoice } from "@/components/agent-tools";
import { Badge, Button, ErrorText, Field, Fill } from "@/components/ui";
import { placeLabel } from "@/lib/places";
import { STAGE_ORDER, type PipelineStage, type PipelineStats, type StreamEvent } from "@/lib/types";

type Conv = { id: string; project_id: string | null; title: string; model: string | null; updated_at: number };
type Project = { id: string; name: string; default_model: string | null };
type Model = { tag: string; name: string; available: boolean; params_b: number };
type Msg = { id?: string; role: "user" | "assistant"; content: string; stats?: PipelineStats | null };
type Live = { stage: PipelineStage; progress: number; etaMs: number; message: string; logs: string[] };

export default function ChatPage() {
  const { me, refresh } = useMe();
  const convs = useApi<{ conversations: Conv[] }>("/api/conversations");
  const projects = useApi<{ projects: Project[] }>("/api/projects");
  const models = useApi<{ models: Model[] }>("/api/models");
  const [convId, setConvId] = useState<string | null>(null);
  const [chosen, setModel] = useState("");
  // "Open chat" on the Projects page links to /app?project=<id>. useSearchParams (not window.location) is already
  // up to date during a client-side navigation.
  const search = useSearchParams();
  const [projectId, setProjectId] = useState<string>(() => search.get("project") ?? "");
  // Only one of the user's own projects is ever sent; an unknown id from the URL falls back to "No project".
  const validProject = projects.data?.projects.some((p) => p.id === projectId) ? projectId : "";
  const available = (models.data?.models ?? []).filter((m) => m.available);
  const model = chosen || available[0]?.tag || "";
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [live, setLive] = useState<Live | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [withTools, setWithTools] = useState(false);
  const [picking, setPicking] = useState(true); // the picker folds away when a message is sent, to leave room for the run
  const tools = useToolChoice(withTools);
  const useThem = withTools && !!tools.pid && tools.count > 0;
  // The next message waits for a run with tools: its answer belongs before it.
  const working = msgs.some((m) => isRunMessage(m.id) && !m.content);
  const abort = useRef<AbortController | null>(null);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => { endRef.current?.scrollIntoView({ block: "end" }); }, [msgs, live]);

  const open = useCallback(async (id: string) => {
    const r = await api<{ conversation: Conv; messages: Msg[] }>(`/api/conversations/${id}`);
    setConvId(id); setMsgs(r.messages); setProjectId(r.conversation.project_id ?? "");
    if (r.conversation.model) setModel(r.conversation.model);
  }, []);

  function newChat() { setConvId(null); setMsgs([]); setError(""); }

  function pickProject(id: string) {
    setProjectId(id);
    const p = projects.data?.projects.find((x) => x.id === id);
    if (p?.default_model && available.some((m) => m.tag === p.default_model)) setModel(p.default_model);
  }

  async function send() {
    const prompt = input.trim();
    if (!prompt || busy || working || !model) return;
    if (useThem) return sendWithTools(prompt);
    setInput(""); setError(""); setBusy(true);
    setMsgs((m) => [...m, { role: "user", content: prompt }, { role: "assistant", content: "" }]);
    const ac = new AbortController();
    abort.current = ac;
    try {
      const csrf = me.csrf;
      setCsrf(csrf);
      const res = await fetch("/api/ui/chat", {
        method: "POST", credentials: "same-origin", signal: ac.signal,
        headers: { "Content-Type": "application/json", "x-csrf-token": csrf },
        body: JSON.stringify({ conversationId: convId, projectId: convId ? null : validProject || null, model, prompt }),
      });
      if (!res.ok || !res.body) {
        const j = await res.json().catch(() => ({}));
        throw new Error((j as { error?: { message?: string } }).error?.message ?? `Request failed (${res.status})`);
      }
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let i: number;
        while ((i = buf.indexOf("\n\n")) >= 0) {
          const line = buf.slice(0, i).trim();
          buf = buf.slice(i + 2);
          if (!line.startsWith("data:")) continue;
          handle(JSON.parse(line.slice(5)) as StreamEvent);
        }
      }
    } catch (e) {
      if ((e as Error).name !== "AbortError") setError(e instanceof Error ? e.message : "Failed");
    } finally {
      setBusy(false); setLive(null); abort.current = null;
      void convs.reload(); void refresh();
    }
  }

  /** Sends the message as a run with tools; the empty answer below it follows the run (ChatRun). */
  async function sendWithTools(prompt: string) {
    setError(""); setBusy(true);
    try {
      const r = await api<{ conversationId: string; runId: string }>("/api/ui/chat/tools", { method: "POST", body: { conversationId: convId, projectId: convId ? null : validProject || null, model, prompt, use: tools.use } });
      setInput(""); setPicking(false); setConvId(r.conversationId);
      setMsgs((m) => [...m, { role: "user", content: prompt }, { id: r.runId, role: "assistant", content: "" }]);
      void convs.reload();
    } catch (e) { setError(e instanceof Error ? e.message : "Failed"); } // the text stays in the box, to try again
    setBusy(false);
  }

  function handle(ev: StreamEvent) {
    if (ev.type === "status") setLive({ stage: ev.stage, progress: ev.progress, etaMs: ev.etaMs, message: ev.message, logs: ev.logs });
    else if (ev.type === "token") setMsgs((m) => { const c = [...m]; const last = c[c.length - 1]; c[c.length - 1] = { ...last, content: last.content + ev.text }; return c; });
    else if (ev.type === "tool_calls") setMsgs((m) => { const c = [...m]; const last = c[c.length - 1]; c[c.length - 1] = { ...last, content: last.content + ev.tool_calls.map((t) => `\n🔧 ${t.function.name}(${t.function.arguments})`).join("") }; return c; });
    else if (ev.type === "done") { setConvId(ev.conversationId ?? null); setMsgs((m) => { const c = [...m]; c[c.length - 1] = { ...c[c.length - 1], stats: ev.stats }; return c; }); }
    else if (ev.type === "error") { setError(ev.message); }
  }

  const grouped = new Map<string, Conv[]>();
  for (const c of convs.data?.conversations ?? []) {
    const k = c.project_id ?? "";
    grouped.set(k, [...(grouped.get(k) ?? []), c]);
  }
  const pname = (id: string) => (id ? projects.data?.projects.find((p) => p.id === id)?.name ?? "Project" : "Chats");

  return (
    <div className="flex h-full">
      <div className="flex w-64 shrink-0 flex-col border-r border-white/10 p-2">
        <Button onClick={newChat} className="mb-2 flex items-center justify-center gap-1"><Plus size={14} /> New chat</Button>
        <div className="flex-1 space-y-3 overflow-y-auto" aria-label="Conversations">
          {[...grouped.entries()].map(([pid, list]) => (
            <div key={pid}>
              <div className="px-2 pb-1 text-xs uppercase tracking-wide text-slate-500">{pname(pid)}</div>
              {list.map((c) => (
                <div key={c.id} className={`group flex items-center rounded-lg px-2 py-1 text-sm ${c.id === convId ? "bg-white/10" : "hover:bg-white/5"}`}>
                  <button className="min-w-0 flex-1 truncate text-left" onClick={() => void open(c.id)}>{c.title}</button>
                  <button aria-label={`Delete ${c.title}`} className="hidden text-slate-500 hover:text-red-300 group-hover:block" onClick={async () => { await api(`/api/conversations/${c.id}`, { method: "DELETE" }); if (c.id === convId) newChat(); void convs.reload(); }}><Trash2 size={13} /></button>
                </div>
              ))}
            </div>
          ))}
        </div>
      </div>

      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center gap-2 border-b border-white/10 p-2 text-sm">
          <select aria-label="Model" value={model} onChange={(e) => setModel(e.target.value)} className="rounded-lg border border-white/10 bg-black/40 px-2 py-1">
            {available.length === 0 && <option value="">No models online</option>}
            {available.map((m) => <option key={m.tag} value={m.tag}>{m.name} ({m.params_b}B)</option>)}
          </select>
          <select aria-label="Project" value={validProject} disabled={!!convId} onChange={(e) => pickProject(e.target.value)} className="rounded-lg border border-white/10 bg-black/40 px-2 py-1 disabled:opacity-60">
            <option value="">No project</option>
            {(projects.data?.projects ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
          <button type="button" aria-pressed={withTools} onClick={() => setWithTools(!withTools)} className={`flex items-center gap-1 rounded-lg border px-2 py-1 ${withTools ? "border-indigo-400/60 bg-indigo-500/20" : "border-white/10 bg-black/40"}`}><Wrench size={14} /> Tools</button>
          {me.limits.unlimited ? <Badge tone="indigo">Unlimited (admin)</Badge> : me.limits.monthlyTokenCap !== null && <Badge>{fmt(me.limits.monthlyTokensUsed)} / {fmt(me.limits.monthlyTokenCap)} tokens</Badge>}
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-4" aria-live="polite">
          {msgs.length === 0 && <div className="mx-auto mt-24 max-w-md text-center text-slate-400"><h1 className="mb-2 text-2xl font-semibold text-slate-200">How can the network help?</h1><p>Pick a model, optionally a project for shared instructions, and ask anything.</p></div>}
          {msgs.map((m, i) => (
            <div key={i} className={`mx-auto max-w-3xl ${m.role === "user" ? "text-right" : ""}`}>
              {isRunMessage(m.id) && !m.content ? null : <div className={`inline-block max-w-full rounded-2xl px-4 py-2 text-left ${m.role === "user" ? "bg-indigo-500/30" : "bg-white/[0.05]"}`}>
                <div className="prose-chat" data-testid={`msg-${m.role}`}>{m.content || (busy && i === msgs.length - 1 ? "…" : "")}</div>
              </div>}
              {isRunMessage(m.id) && <ChatRun key={m.id} id={m.id} waiting={!m.content} onError={setError} onAnswer={(content) => { setMsgs((l) => l.map((x) => (x.id === m.id ? { ...x, content } : x))); void refresh(); }} />}
              {m.stats && <Stats s={m.stats} />}
            </div>
          ))}
          {live && <LiveStatus l={live} />}
          <div ref={endRef} />
        </div>

        <div className="border-t border-white/10 p-3">
          <ErrorText>{error}</ErrorText>
          {withTools && (
            <section aria-label="Tools for the next message" data-testid="chat-tools" className="mx-auto mb-2 max-w-3xl space-y-3 rounded-xl border border-white/10 bg-white/[0.03] p-3 text-sm">
              <ErrorText>{tools.error}</ErrorText>
              {tools.off && <p className="text-amber-300">Tools are switched off on this gateway.</p>}
              <p className="flex flex-wrap items-center gap-1" data-testid="chat-tools-summary">
                {useThem ? <>The next message may use {tools.count} {tools.count === 1 ? "tool" : "tools"}, running only on: {[...tools.usedPlaces].map((p) => <Badge key={p} tone="indigo">{placeLabel(p)}</Badge>)}</> : "Choose a project and at least one tool. Until then the next message is sent without tools."}
              </p>
              <details open={picking} onToggle={(e) => setPicking(e.currentTarget.open)}>
                <summary className="cursor-pointer text-slate-300">Choose the tools and where they run</summary>
                <div className="mt-2 max-h-[45vh] space-y-3 overflow-y-auto pr-1">
                  <Field label="Project the tools work on" hint="A project on the gateway, with its files. It is separate from the chat project above."><ProjectSelect c={tools} /></Field>
                  <ToolPicker c={tools} />
                </div>
              </details>
            </section>
          )}
          <form className="mx-auto flex max-w-3xl items-end gap-2" onSubmit={(e) => { e.preventDefault(); void send(); }}>
            <textarea aria-label="Message" value={input} onChange={(e) => setInput(e.target.value)} rows={2} maxLength={32000} placeholder={working ? "The model is still working with its tools…" : "Message the network…"}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void send(); } }}
              className="flex-1 resize-none rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm outline-none focus:border-indigo-400" />
            {busy
              ? <Button type="button" variant="ghost" aria-label="Stop" onClick={() => abort.current?.abort()}><Square size={16} /></Button>
              : <Button type="submit" aria-label="Send" disabled={!input.trim() || !model || working}><Send size={16} /></Button>}
          </form>
        </div>
      </div>
    </div>
  );
}

function LiveStatus({ l }: { l: Live }) {
  return (
    <div className="mx-auto max-w-3xl rounded-xl border border-white/10 bg-white/[0.03] p-3 text-xs" data-testid="live-status">
      <div className="mb-2 flex flex-wrap gap-1">
        {STAGE_ORDER.map((s) => <Badge key={s} tone={s === l.stage ? "indigo" : STAGE_ORDER.indexOf(s) < STAGE_ORDER.indexOf(l.stage) ? "green" : "slate"}>{s}</Badge>)}
      </div>
      <div className="h-1.5 overflow-hidden rounded bg-white/10"><Fill pct={Math.round(l.progress * 100)} className="fill-indigo-400" /></div>
      <div className="mt-1 flex justify-between text-slate-400"><span>{l.message}</span><span>ETA {(l.etaMs / 1000).toFixed(1)}s</span></div>
      {l.logs.length > 0 && <pre className="mt-2 max-h-24 overflow-auto text-slate-500">{l.logs.slice(-5).join("\n")}</pre>}
    </div>
  );
}

function Stats({ s }: { s: PipelineStats }) {
  return (
    <details className="mt-1 text-xs text-slate-500">
      <summary className="cursor-pointer">{s.model} · {fmt(s.usage.total_tokens)} tokens · {(s.durationMs / 1000).toFixed(1)}s · {s.mode}</summary>
      <div className="mt-1 space-y-0.5">
        <div>Clusters: {s.clusters.join(" → ") || "n/a"} · {s.peers} peers · {s.shards} shards</div>
        <div>Compression ({s.compressionFormat}): {fmtBytes(s.rawBytes)} → {fmtBytes(s.compressedBytes)} ({s.savingsPct.toFixed(0)}% saved)</div>
        <div>{s.tokensPerSec.toFixed(1)} tok/s · prompt {s.usage.prompt_tokens} / completion {s.usage.completion_tokens}</div>
      </div>
    </details>
  );
}
