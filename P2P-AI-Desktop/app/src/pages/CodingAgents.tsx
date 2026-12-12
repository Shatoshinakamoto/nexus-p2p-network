/**
 * pages/CodingAgents.tsx -- the Coding agents page (B4 agents matrix of the tool-triage plan, 2026-12-12;
 * docs/features/coding-agents.md).
 *
 * Purpose: point the coding-agent CLIs installed on this computer (Claude Code, Codex CLI) at a P2P-AI gateway. One
 * row per agent: is it on PATH, which model, which effort, and the launcher to run. The app writes the agent's own
 * settings file (Claude Code `--settings` file, Codex profile file) plus a launcher, and Remove deletes only those. The
 * person's own ~/.claude/settings.json and ~/.codex/config.toml are never touched.
 *
 * Trust boundary: everything shown comes from Rust (core agents.rs), which reads the app's own files back through
 * allow-lists; model names typed here and read back are rendered as React text only (CWE-79). The gateway key is typed
 * into a password field and handed to Rust once; Rust writes it to an owner-only file and never returns it, and this
 * page clears the field right after (CWE-522, CWE-532). "Make a key" never shows the key at all.
 * Security: every value is re-checked in Rust (model and URL allow-lists, context range, CWE-20). Removing an agent's
 * files and forgetting the key ask first (NIST AC-2 style confirmation for destructive steps). The gateway's CA is
 * trusted only for this setup's own address, decided in Rust, not here (CWE-295).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts and view.ts.
 */
import { useCallback, useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { AGENT_CONTEXT_DEFAULT, AGENT_CONTEXT_MAX, AGENT_CONTEXT_MIN, agentContext, effortLabel } from "../view.ts";
import { useApp } from "../state.tsx";
import { Badge, Button, Field, Panel, Select, TextInput } from "../components/ui/index.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";

/** What the person is choosing for one agent before Save. */
interface Draft { model: string; effort: string }

export function CodingAgentsPage() {
  const app = useApp();
  const ask = useConfirm();
  const dir = app.dir.trim();
  const [page, setPage] = useState<ipc.AgentsPage | null>(null);
  const [url, setUrl] = useState("");
  const [context, setContext] = useState(String(AGENT_CONTEXT_DEFAULT));
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const [models, setModels] = useState<string[]>([]);
  // SECURITY: the key lives in this field only until Save; it is cleared right after, success or not (CWE-522).
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (): Promise<ipc.AgentsPage | null> => {
    const got = await ipc.agentsView(dir);
    if (!got.ok) { app.fail(got.error); return null; }
    setPage(got.value);
    // Drafts start from what the app's files hold now; an agent with no files starts at effort "off".
    setDrafts((old) => {
      const next: Record<string, Draft> = {};
      for (const r of got.value.view.rows) next[r.id] = old[r.id] ?? { model: r.model, effort: r.effort || "off" };
      return next;
    });
    return got.value;
  }, [dir]);

  useEffect(() => {
    void (async () => {
      const p = await load();
      if (!p) return;
      // The address: what a configured agent already uses, else this setup's own gateway, else empty.
      const used = p.view.rows.find((r) => r.configured && r.gateway_url)?.gateway_url;
      setUrl((u) => u || used || p.local_url || "");
    })();
  }, [load]);

  useEffect(() => {
    // Model names for the dropdown: this gateway's catalog, when the open folder is a gateway. Free text still works,
    // so a gateway that cannot be read (a node-only setup) just leaves the list empty, without an error.
    if (!dir) return;
    void ipc.gatewayModels(dir).then((r) => { if (r.ok) setModels(r.value.models.map((m) => m.name).slice(0, 200)); });
  }, [dir]);

  const run = async (step: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    try { await step(); } finally { setBusy(false); }
  };

  const saveKey = () => run(async () => {
    const k = key;
    setKey("");
    if (!k.trim()) return app.fail("Paste a key first. Keys for people start with p2p-.");
    const r = await ipc.agentsSaveKey(k);
    if (!r.ok) return app.fail(r.error);
    await load();
    app.say("The key is saved in a file only your account can read. The agents read it from there when they start.");
  });

  const makeKey = () => run(async () => {
    const r = await ipc.agentsMakeKey(dir);
    if (!r.ok) return app.fail(r.error);
    await load();
    app.say("A key named \"coding agents\" was made on this gateway and saved for the agents. The window never shows it.");
  });

  const forgetKey = () => run(async () => {
    // SECURITY: the agents stop working until a new key is saved, so ask first.
    if (!(await ask({
      title: "Forget the agents' key?",
      body: "The key file is deleted from this computer. The agents cannot reach the gateway until you save a key again. " +
        "The key itself stays valid on the gateway; delete it on the API keys page to cut it off.",
      yes: "Forget key", danger: true,
    }))) return;
    const r = await ipc.agentsForgetKey();
    if (!r.ok) return app.fail(r.error);
    await load();
    app.say("The agents' key is deleted from this computer.");
  });

  const apply = (row: ipc.AgentRow) => run(async () => {
    const d = drafts[row.id];
    const ctx = agentContext(context);
    if (ctx === null) return app.fail(`The context window must be a whole number of tokens from ${AGENT_CONTEXT_MIN} to ${AGENT_CONTEXT_MAX}.`);
    if (!d || !d.model.trim()) return app.fail(`Choose a model for ${row.label} first.`);
    if (!url.trim()) return app.fail("Type the gateway's address first, for example https://gateway.example:8443.");
    const r = await ipc.agentsApply(dir, row.id, url.trim(), d.model.trim(), d.effort, ctx);
    if (!r.ok) return app.fail(r.error);
    await load();
    app.say(`${row.label} now uses ${r.value.model} through ${r.value.gateway_url}. Start it with ${r.value.launch}`);
  });

  const remove = (row: ipc.AgentRow) => run(async () => {
    if (!(await ask({
      title: `Remove the app's files for ${row.label}?`,
      body: `These files are deleted: ${row.files.join(", ")}. ${row.label} itself and your own settings stay as they are.`,
      yes: "Remove", danger: true,
    }))) return;
    const r = await ipc.agentsRemove(row.id);
    if (!r.ok) return app.fail(r.error);
    await load();
    app.say(`The app's files for ${row.label} are removed.`);
  });

  const setDraft = (id: string, part: Partial<Draft>) =>
    setDrafts((old) => ({ ...old, [id]: { ...(old[id] ?? { model: "", effort: "off" }), ...part } }));

  if (!page) return <Panel><p className="m-0 text-[13px] text-muted">Reading the agents on this computer...</p></Panel>;
  const v = page.view;
  const local = page.local_url;

  return (
    <div className="flex flex-col gap-4">
      <Panel title="Gateway key"
        note="The agents send this key to the gateway. It is saved in a file only your account can read; the agents' own files hold the path to it, never the key."
        actions={v.key_saved ? <Badge tone="ok">Key saved</Badge> : <Badge tone="warn">No key yet</Badge>}>
        <div className="flex flex-col gap-3">
          {local && (
            <div className="flex flex-wrap items-center gap-3">
              <Button variant="primary" disabled={busy} onClick={() => void makeKey()}>Make a key on this gateway</Button>
              <span className="text-xs text-muted">Makes a key named "coding agents" on the gateway of the open setup folder and saves it here.</span>
            </div>
          )}
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Or paste a key" hint="A key for people from any P2P-AI gateway (it starts with p2p-). It is not shown again." className="min-w-[280px] flex-1">
              <TextInput type="password" autoComplete="off" spellCheck={false} value={key} placeholder="p2p-..."
                onChange={(e) => setKey(e.target.value)} aria-label="Gateway key for the agents" />
            </Field>
            <Button disabled={busy || !key.trim()} onClick={() => void saveKey()}>Save key</Button>
            {v.key_saved && <Button variant="danger" disabled={busy} onClick={() => void forgetKey()}>Forget key</Button>}
          </div>
        </div>
      </Panel>

      <Panel title="Gateway" note="Every agent on this page uses this address and context window when you press Save on its row.">
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Gateway address"
            hint="https://host:port, or http only on this computer (127.0.0.1). No path. This setup's own certificate authority is trusted only when the address is this setup's own gateway."
            className="min-w-[280px] flex-1">
            <TextInput value={url} spellCheck={false} placeholder="https://gateway.example:8443" onChange={(e) => setUrl(e.target.value)} />
          </Field>
          {local && url.trim() !== local && <Button onClick={() => setUrl(local)}>Use this computer's gateway</Button>}
          <Field label="Context window (tokens)" hint={`How much the agent may put in one request, ${AGENT_CONTEXT_MIN} to ${AGENT_CONTEXT_MAX}. Use the model's real window or less.`}>
            <TextInput inputMode="numeric" value={context} onChange={(e) => setContext(e.target.value.replace(/[^0-9]/g, "").slice(0, 7))} className="w-36" />
          </Field>
        </div>
      </Panel>

      <Panel title="Agents on this computer" note="An agent counts as installed when its program is on PATH; the app never runs it to check.">
        <datalist id="p2p-agent-models">
          {models.map((m) => <option key={m} value={m} />)}
        </datalist>
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-[13px]">
            <thead>
              <tr className="text-left text-xs text-muted">
                <th className="py-2 pr-3 font-medium">Agent</th>
                <th className="py-2 pr-3 font-medium">Model</th>
                <th className="py-2 pr-3 font-medium">Effort</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 font-medium"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {v.rows.map((r) => {
                const d = drafts[r.id] ?? { model: r.model, effort: r.effort || "off" };
                return (
                  <tr key={r.id} className="border-t border-line align-top" data-agent={r.id}>
                    <td className="py-3 pr-3">
                      <div className="font-medium">{r.label}</div>
                      <div className="text-xs text-muted">{`${r.dialect} API`}</div>
                    </td>
                    <td className="py-3 pr-3">
                      <TextInput list="p2p-agent-models" spellCheck={false} value={d.model} placeholder="model name"
                        aria-label={`Model for ${r.label}`} onChange={(e) => setDraft(r.id, { model: e.target.value })} className="w-56" />
                    </td>
                    <td className="py-3 pr-3">
                      <Select value={d.effort} className="min-w-[11rem]" aria-label={`Effort for ${r.label}`} onChange={(e) => setDraft(r.id, { effort: e.target.value })}>
                        {v.efforts.map((x) => <option key={x} value={x}>{effortLabel(x)}</option>)}
                      </Select>
                    </td>
                    <td className="py-3 pr-3">
                      <div className="flex flex-col items-start gap-1">
                        {r.installed ? <Badge tone="ok">On PATH</Badge> : <Badge>Not found on PATH</Badge>}
                        {r.configured ? <Badge tone="accent">Set up</Badge> : <Badge>Not set up</Badge>}
                      </div>
                    </td>
                    <td className="py-3">
                      <div className="flex flex-wrap gap-2">
                        <Button variant="primary" disabled={busy || !v.key_saved}
                          title={v.key_saved ? undefined : "Save a key first"} onClick={() => void apply(r)}>Save</Button>
                        {r.configured && <Button variant="danger" disabled={busy} onClick={() => void remove(r)}>Remove</Button>}
                      </div>
                      {r.configured && r.launch && (
                        <p className="m-0 mt-2 text-xs text-muted">Start it with <code className="break-all text-fg">{r.launch}</code></p>
                      )}
                      {r.configured && r.files.length > 0 && (
                        <details className="mt-1 text-xs text-muted">
                          <summary className="cursor-pointer">Files the app wrote</summary>
                          <ul className="m-0 mt-1 pl-4">{r.files.map((f) => <li key={f} className="break-all">{f}</li>)}</ul>
                        </details>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="Good to know">
        <ul className="m-0 flex flex-col gap-2 pl-4 text-[13px]">
          <li>Add <code className="break-all">{v.bin_dir}</code> to PATH to start the agents as <code>p2p-claude</code> and <code>p2p-codex</code>. Run <code>claude</code> or <code>codex</code> as usual to use them the way you had them before.</li>
          <li>Effort Off turns the model's thinking off; Low, Medium and High turn it on. Open models on the network think or not, so the level is a hint, and Off answers fastest.</li>
          <li>Your own <code>~/.claude/settings.json</code> and <code>~/.codex/config.toml</code> are not changed. Remove deletes only the files listed under each agent.</li>
          <li>Prompts go to the gateway's nodes, which may be other people's computers. Choose a gateway and key you trust with your code.</li>
        </ul>
      </Panel>
    </div>
  );
}
