/**
 * pages/Nodes.tsx -- Gateway view: join files for volunteers and the attached nodes with Approve and Revoke, moved
 * from the first page without changing what they do (phase R1).
 *
 * Trust boundary: node names, claims and models are other people's claims, read from the gateway admin API by the
 * Rust core; they are rendered as React text only (CWE-79). The join file holds the enrollment token, so Rust writes
 * it owner-only and this page never sees the token (CWE-522).
 * Security: approving lets a node receive users' prompts, so the operator confirms who and what first (NIST AC-3);
 * Cancel is the default. The trust level is one of four fixed values, checked again in Rust (CWE-20).
 * "Load a model" (admin port step 2, from the website's model slots) asks chosen nodes to download and load one model
 * through the gateway's POST /api/pull. Each node still decides: it pulls only when its own operator allows it and
 * keeps the result only when the content has the signed digest (ADR-005, CWE-494). The operator confirms first
 * (NIST AC-3); the name, digest and peer ids are checked again in Rust (CWE-20); results are React text (CWE-79).
 * Dev-Orchestrator (ADR-039 M4): such a setup can also write slot invitations, join files without the enrollment
 * token. A node joining with one is measured and capped by the hub instead of trusted, so the file is not a secret;
 * owner files still carry the token. The slot board panel is read-only (components/SlotBoard.tsx), and so is the
 * task boards panel (components/Boards.tsx, NR-11).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts.
 */
import { useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { nodeState } from "../view.ts";
import { Badge, Button, Checkbox, Field, Panel, Select, TextInput } from "../components/ui/index.tsx";
import { digestChoices, HOURS, modelChoices } from "../easy.ts";
import { useModels } from "../useModels.ts";
import { ComboInput, NumberInput, PathInput } from "../components/ui/pickers.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";
import { SlotBoardPanel } from "../components/SlotBoard.tsx";
import { BoardsPanel } from "../components/Boards.tsx";
import { LocalBoardsPanel } from "../components/LocalBoards.tsx";

const TRUST_HINT = "private: your own machines; trusted: people you know; public: anyone. Empty uses the gateway's default.";

/** The four trust choices (empty = the gateway's default). */
export function TrustOptions() {
  return (
    <>
      <option value="">gateway default</option>
      <option value="private">private</option>
      <option value="trusted">trusted</option>
      <option value="public">public</option>
    </>
  );
}

export function NodesPage() {
  const app = useApp();
  const ask = useConfirm();
  const dir = app.dir.trim();
  const [issuePath, setIssuePath] = useState("");
  const { sources, load: loadModels } = useModels(dir, true);
  const [hours, setHours] = useState("24");
  const [trust, setTrust] = useState("");
  const [slot, setSlot] = useState(false);
  // The Dev-Orchestrator switch as this setup was made (read back from .env) or is being set up.
  const orch = app.values["dev-orchestrator"] === true;
  const [nodes, setNodes] = useState<ipc.NodeList | null>(null);
  const [pullName, setPullName] = useState("");
  const [pullDigest, setPullDigest] = useState("");
  const [pullPeers, setPullPeers] = useState<string[]>([]);
  const [pullLocal, setPullLocal] = useState(false);
  const [pulling, setPulling] = useState(false);
  const [pulled, setPulled] = useState<ipc.Pulled | null>(null);

  const writeJoin = async () => {
    const asSlot = orch && slot;
    const got = await ipc.issueJoin(dir, Number(hours), issuePath.trim(), asSlot);
    if (!got.ok) return app.fail(got.error);
    const j = got.value;
    app.say(`Join file written: ${j.path}\nGateway ${j.gateway_id} at ${j.gateway_url}, valid until ${j.expires} (UTC).\n` +
      (asSlot
        ? "It is a slot invitation without your token: the helper's node is measured and gets a capped place, never your own trust."
        : "It holds your enrollment token: send it privately (not in a public chat), and delete your copy once it is sent."));
  };

  /** Reads the node list; returns false on an error (already shown). */
  const refresh = async (report: boolean): Promise<boolean> => {
    const got = await ipc.listNodes(dir);
    if (!got.ok) { app.fail(got.error); return false; }
    setNodes(got.value);
    if (report) {
      const n = got.value.nodes;
      if (n.length === 0) app.say("No node is attached yet. Send a join file, then press Refresh.");
      else app.say(`${n.length} node(s) attached, ${n.filter((x) => x.approved === false).length} waiting for approval.`);
    }
    return true;
  };

  const setApproval = async (n: ipc.AttachedNode, approve: boolean) => {
    const c = n.claimed;
    const who = n.node_name || n.peer_id;
    // SECURITY: an approved node receives users' prompts, so the operator confirms who and what (NIST AC-3).
    if (approve && !(await ask({
      title: `Approve ${who}?`,
      body: `It will receive your users' prompts, limited to what it claims now: ${c.vram_gb} GB GPU, ${c.ram_gb} GB RAM, ${c.cpu_cores} cores.`,
      yes: "Approve",
    }))) return;
    const r = await ipc.setApproval(dir, n.peer_id, approve, trust);
    if (!r.ok) return app.fail(r.error); // the error names the problem, never the admin key
    if (await refresh(false)) app.say(`${who} ${approve ? "approved" : "revoked"}.`);
  };

  const waiting = nodes ? nodes.nodes.filter((n) => n.approved === false).length : 0;
  // Only nodes that may get work can load a model; the gateway refuses the others ("not_approved").
  const loadable = nodes ? nodes.nodes.filter((n) => n.approved !== false) : [];
  const nameOf = (target: string) => {
    if (target === "local") return "this gateway's own Ollama";
    const n = nodes?.nodes.find((x) => `peer:${x.peer_id}` === target);
    return n?.node_name || target;
  };

  const loadModel = async () => {
    const model = pullName.trim();
    const digest = pullDigest.trim();
    const count = pullPeers.length + (pullLocal ? 1 : 0);
    if (!model) return app.fail("Type the model's name first, for example llama3.2:1b.");
    if (count === 0) return app.fail("Choose at least one node, or this gateway's own Ollama.");
    // SECURITY: a pull uses the nodes' disks and network for a long time, so the operator confirms (NIST AC-3).
    if (!(await ask({
      title: `Load ${model} on ${count} target(s)?`,
      body: "Each node downloads the model only when its own operator allows pulls and that model, and keeps it only when its content has the signed digest. " +
        "Large models take many minutes; the gateway runs one pull at a time.",
      yes: "Load model",
    }))) return;
    setPulling(true);
    setPulled(null);
    app.say(`Loading ${model}. This can take up to 30 minutes per node; the page stays usable.`);
    const r = await ipc.pullModel(dir, model, digest, pullPeers, pullLocal);
    setPulling(false);
    if (!r.ok) return app.fail(r.error);
    setPulled(r.value);
    const good = r.value.results.filter((x) => x.ok).length;
    app.say(`${model}: loaded on ${good} of ${r.value.results.length} target(s).`);
    void refresh(false);
  };

  return (
    <>
      <Panel title="Join files for volunteers" note="After Set up and Start, write one file per volunteer and send it over a private channel. It holds your gateway's enrollment token. New nodes still wait for your approval.">
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Save as" hint="Where to save the new file, for example C:\Users\you\Documents\alice.p2pjoin. It must not exist yet." className="min-w-[260px] flex-1">
            <PathInput kind="join" title="Save the new join file as" save="volunteer.p2pjoin" onProblem={app.fail} value={issuePath} onChange={setIssuePath} placeholder="full path of the new join file" />
          </Field>
          <Field label="Valid for (hours)" hint="How long the file can be used to join, 1 to 720 hours. After that the volunteer needs a new file." className="w-[170px]">
            <NumberInput min={1} max={720} choices={HOURS} value={hours} onChange={setHours} />
          </Field>
          <Button variant="primary" onClick={() => void writeJoin()}>Write join file</Button>
        </div>
        {orch && (
          <Checkbox label="Slot invitation (no token)" checked={slot} onChange={setSlot}
            hint="For a helper's node: the file holds no enrollment token, and the node gets a capped, measured slot. Leave it off for your own machines." />
        )}
      </Panel>

      {orch && <SlotBoardPanel dir={dir} fail={app.fail} />}

      <BoardsPanel dir={dir} fail={app.fail} />

      <LocalBoardsPanel />

      <Panel title="Nodes" note="A new node gets no work until you approve it. Approving lets it receive your users' prompts, with the hardware it claims now as its limits. Revoke stops it at once.">
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Trust level for approvals" hint={TRUST_HINT} className="w-[260px]">
            <Select value={trust} onChange={(e) => setTrust(e.target.value)}><TrustOptions /></Select>
          </Field>
          <Button onClick={() => void refresh(true)}>Refresh</Button>
          {nodes && <span className="ml-auto text-[13px] text-muted">{nodes.nodes.length} attached · {waiting} waiting for you</span>}
        </div>
        {nodes && nodes.nodes.length > 0 && (
          <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
            <table className="w-full min-w-[680px] border-collapse text-[13px]">
              <thead>
                <tr className="bg-well text-left text-xs font-semibold text-muted">
                  <th className="px-4 py-2.5">Node</th><th className="px-4 py-2.5">Claims</th><th className="px-4 py-2.5">Models</th>
                  <th className="px-4 py-2.5">State</th><th className="px-4 py-2.5"><span className="sr-only">Action</span></th>
                </tr>
              </thead>
              <tbody>
                {nodes.nodes.map((n) => (
                  <tr key={n.peer_id} className="border-t border-line">
                    <td className="px-4 py-2.5 font-medium" title={`peer id ${n.peer_id}, last seen ${n.last_seen_s} s ago`}>{n.node_name || "(no name)"}</td>
                    <td className="px-4 py-2.5 text-muted">{n.claimed.vram_gb} GB GPU, {n.claimed.ram_gb} GB RAM, {n.claimed.cpu_cores} cores</td>
                    <td className="px-4 py-2.5 font-mono text-xs">{n.models.join(", ") || "none loaded"}</td>
                    <td className="px-4 py-2.5"><Badge round tone={n.approved === false ? "warn" : n.approved ? "ok" : "muted"}>{nodeState(n.approved, n.routed)}</Badge></td>
                    <td className="px-4 py-2.5 text-right">
                      {n.approved !== null && (
                        <Button variant={n.approved ? "danger" : "primary"} onClick={() => void setApproval(n, !n.approved)}>
                          {n.approved ? "Revoke" : "Approve"}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel title="Load a model on nodes" note="Asks chosen nodes to download and load one model, without logging in to each machine. A node only does it when its own operator allows pulls and that model. Press Refresh above to list the nodes.">
        <div className="flex flex-wrap items-end gap-2">
          <Field label="Model" hint="The model's name as Ollama knows it, for example llama3.2:1b." className="min-w-[220px] flex-1">
            <ComboInput value={pullName} onChange={setPullName} choices={modelChoices(sources)} onOpen={loadModels} placeholder="llama3.2:1b" />
          </Field>
          <Field label="Digest (optional)" hint="sha256 followed by 64 hex digits. Empty uses the gateway catalog's pin, or the digest another node already reports. Nodes refuse content with a different digest." className="min-w-[260px] flex-1">
            <ComboInput value={pullDigest} onChange={setPullDigest} choices={digestChoices(sources, pullName)} onOpen={loadModels} placeholder="sha256:…" />
          </Field>
          <Button variant="primary" disabled={pulling} onClick={() => void loadModel()}>{pulling ? "Loading…" : "Load model"}</Button>
        </div>
        <div className="mt-2 flex flex-wrap gap-x-5">
          {loadable.map((n) => (
            <Checkbox
              key={n.peer_id}
              label={n.node_name || n.peer_id.slice(0, 12)}
              hint={`${n.claimed.vram_gb} GB GPU · loaded now: ${n.models.join(", ") || "none"}`}
              checked={pullPeers.includes(n.peer_id)}
              onChange={(on) => setPullPeers((p) => (on ? [...p, n.peer_id] : p.filter((x) => x !== n.peer_id)))}
            />
          ))}
          <Checkbox label="This gateway's own Ollama" checked={pullLocal} onChange={setPullLocal}
            hint="The Ollama the gateway itself uses (GATEWAY_OLLAMA_URL). A model whose digest does not match is removed again." />
        </div>
        {pulled && (
          <div className="mt-3">
            <div className="text-[13px] text-muted">
              {pulled.model} · <Badge round tone={pulled.status === "success" ? "ok" : pulled.status === "partial" ? "warn" : "err"}>{pulled.status}</Badge>
              {pulled.digest && <span className="ml-2 font-mono text-xs">{pulled.digest.slice(0, 19)}…</span>}
            </div>
            <ul className="mt-1.5 space-y-1 text-[13px]" aria-label="Load results">
              {pulled.results.map((x) => (
                <li key={x.target} className="flex items-center gap-2">
                  <Badge round tone={x.ok ? "ok" : "err"}>{x.ok ? "loaded" : "failed"}</Badge>
                  <span>{nameOf(x.target)}</span>
                  {x.error && <span className="font-mono text-xs text-muted">{x.error}</span>}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Panel>
    </>
  );
}
