/**
 * pages/Models.tsx -- redesign R3, V8 "Models" of docs/restructure/desktop-visibility-and-redesign.md (Node, Both).
 *
 * Purpose: what this computer's node serves, what its Ollama holds on disk (size, digest, family, quantization) and
 * what is in memory now, plus the node's own status line. Read-only, except the Split model panel (Split.tsx),
 * which starts and stops the split helper when the setup has a split model.
 * Also hosts the licence-acceptance producer panel (ADR-046, brainstorm page 12): the operator selects which
 * model licences to accept and gets a flow-file `licence` block. The gateway enforces it fail-closed; this page
 * only produces the block (CWE-863 / NIST AC-3, CM-7).
 * Trust boundary: everything comes from Rust (core node_local.rs), which asks the node container with three fixed
 * URLs and cuts and cleans every string. Model names are chosen by whoever published the model: rendered as React
 * text only (CWE-79). The licence panel's output is a static JSON block built from a compiled-in registry.
 * Security: no input reaches a command; automatic refresh is opt-in, 5 s apart, and stops when the page closes
 * (CWE-400). Licence selection is stored locally per profile name (operator choices only, no secrets).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts, view.ts and the shared helpers of Gateway.tsx.
 */
import * as ipc from "../ipc.ts";
import { bytesText } from "../view.ts";
import { Badge, Panel } from "../components/ui/index.tsx";
import { LicencePanel } from "../components/LicencePanel.tsx";
import { PreDownloadPhysicsCard } from "../components/PreDownloadPhysicsCard.tsx";
import { Controls, NO_DIR, Stat, useRead } from "./Gateway.tsx";
import { SplitPanel } from "./Split.tsx";

const TD = "px-4 py-2.5";

/** True when `name` is one of `list`, ignoring a missing ":latest" tag on either side (Ollama adds it). */
function sameModel(name: string, list: string[]): boolean {
  const n = name.endsWith(":latest") ? name.slice(0, -7) : name;
  return list.some((m) => (m.endsWith(":latest") ? m.slice(0, -7) : m) === n);
}

export function ModelsPage() {
  const { dir, value: x, load, auto, setAuto } = useRead(ipc.localNode);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  const node = x?.node;
  const disk = x ? x.models.reduce((a, m) => a + m.size_bytes, 0) : 0;
  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      <LicencePanel profile="models" />
      <PreDownloadPhysicsCard servedDiskBytes={disk} />
      <SplitPanel />
      {x && (
        <>
          <div className="flex flex-wrap gap-3">
            <Stat label="Node" value={node ? (node.registered ? "Joined" : "Not joined") : "Not answering"}
              sub={node ? `${node.mode || "node"} ${node.version}, ${node.active_jobs} job(s) running` : x.node_error} />
            <Stat label="Served" value={String(x.served.length)} sub={x.served.join(", ") || "none set in .env"} />
            <Stat label="On disk" value={bytesText(disk)} sub={`${x.models.length} model(s) in Ollama`} />
            <Stat label="In memory" value={String(x.running.length)} sub={x.running.map((r) => r.name).join(", ") || "none loaded now"} />
          </div>
          {/* A node status without the ADR-039 fields (an older node, or the UI smoke's mock) has no upstreams list:
              treat it as one upstream instead of crashing the page. */}
          {node && (node.upstreams ?? []).length > 1 && (
            <Panel title="Upstreams" note={`The gateways and Dev-Orchestrators this node serves, main first (${node.upstream_mode || "main-first"}). On standby, an upstream only gets work while main is idle.`}>
              <ul className="space-y-1 text-[13px]" aria-label="Upstreams">
                {(node.upstreams ?? []).map((u) => (
                  <li key={u.name} className="flex flex-wrap items-center gap-2">
                    <Badge round tone={u.online ? "ok" : "muted"}>{u.online ? "online" : "offline"}</Badge>
                    <span className="font-medium">{u.name}</span>
                    <span className="text-muted">{u.kind === "dev-orchestrator" ? "Dev-Orchestrator" : u.kind}{u.gateway_id && ` ${u.gateway_id}`}</span>
                    <span className="text-muted">{u.running} running, {u.queued} queued, {u.available} free</span>
                    {u.standby && <Badge round tone="info">standby</Badge>}
                  </li>
                ))}
              </ul>
            </Panel>
          )}
          <Panel title="Models in Ollama" note="What Ollama holds on this computer, asked through the node. Served means the node offers it to the gateway; loaded means the node has it ready.">
            {x.models_error ? <p className="m-0 text-[13px] text-muted">{x.models_error}</p> : x.models.length === 0 ? (
              <p className="m-0 text-[13px] text-muted">Ollama holds no model yet. Setup downloads the served models on the first Start.</p>
            ) : (
              <div className="-mx-5 overflow-x-auto">
                <table className="w-full min-w-[760px] border-collapse text-left text-[13px]" aria-label="Models in Ollama">
                  <thead><tr className="text-xs text-muted">{["Model", "State", "Size", "Family", "Digest", "Changed"].map((h) => <th key={h} className="px-4 py-2.5 font-medium">{h}</th>)}</tr></thead>
                  <tbody>
                    {x.models.map((m) => {
                      const served = sameModel(m.name, x.served);
                      const loaded = !!node && sameModel(m.name, node.loaded);
                      const run = x.running.find((r) => r.name === m.name);
                      return (
                        <tr key={m.name} className="border-t border-line align-top">
                          <td className={`${TD} font-mono text-xs`}>{m.name}</td>
                          <td className={TD}>
                            <div className="flex flex-wrap gap-1">
                              {served ? <Badge round tone="ok">served</Badge> : <Badge round tone="muted">not served</Badge>}
                              {loaded && <Badge round tone="info">loaded</Badge>}
                              {run && <Badge round tone="info">in memory{run.vram_bytes ? `, ${bytesText(run.vram_bytes)} VRAM` : ""}</Badge>}
                            </div>
                          </td>
                          <td className={TD}>{bytesText(m.size_bytes)}</td>
                          <td className={`${TD} text-muted`}>{[m.family, m.parameter_size, m.quantization].filter(Boolean).join(" ") || "-"}</td>
                          <td className={`${TD} font-mono text-xs text-muted`} title={m.digest ? `sha256:${m.digest}` : "no digest reported"}>{m.digest ? `${m.digest.slice(0, 12)}…` : "-"}</td>
                          <td className={`${TD} whitespace-nowrap text-muted`}>{m.modified_at.slice(0, 10) || "-"}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            {x.served.filter((s) => !x.models.some((m) => sameModel(m.name, [s]))).map((s) => (
              <p key={s} className="m-0 text-[13px] text-muted">Served but not in Ollama yet: <span className="font-mono text-xs">{s}</span> (Start downloads it).</p>
            ))}
          </Panel>
          {node && (
            <Panel title="This computer" note="As the node reports it. GPU use and temperature are its last readings.">
              <p className="m-0 text-[13px]">{node.cpu_cores} CPU cores, {node.ram_gb} GB memory for the node{node.gpus.length === 0 ? ", no GPU" : ""}.</p>
              {node.gpus.map((g, i) => (
                <p key={i} className="m-0 text-[13px]">
                  <span className="font-medium">{g.vendor} {g.model}</span>
                  <span className="text-muted">: {g.vram_gb} GB VRAM ({g.vram_free_gb} GB free), {Math.round(g.util_pct)}% busy{g.temp_c ? `, ${Math.round(g.temp_c)} °C` : ""}</span>
                </p>
              ))}
              {node.counters.length > 0 && (
                <p className="m-0 text-[13px] text-muted">Since the node started: {node.counters.map((c) => `${c.n} ${c.name.replace(/_/g, " ")}`).join(", ")}.</p>
              )}
            </Panel>
          )}
        </>
      )}
    </>
  );
}
