/**
 * pages/Gateway.tsx -- the gateway pages of redesign R2 that need no new gateway code: Gateway overview (G-1), Live
 * jobs (G-2), Audit log (G-11), Toolkit calls (G-6) and Model catalog (G-9, with the additive licence detection
 * column, ADR-046/brainstorm page 12) of docs/restructure/desktop-visibility-and-redesign.md.
 *
 * Trust boundary: everything comes from this gateway's admin API through Rust, which holds the admin key, cuts every
 * string and caps every list. Node names, models and refused request paths are other people's text; they are rendered
 * as React text only (CWE-79). The audit log shows the addresses of admin callers, which the operator needs to judge
 * refused requests; it is read on demand and never stored by the app (NIST AU-6, AU-9).
 * Security: read-only pages; the admin key never reaches the webview (CWE-522). Automatic refresh is opt-in, 5 s
 * apart, and stops when the page closes (CWE-400).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts and view.ts.
 */
import { useCallback, useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { compact, duration, localTime } from "../view.ts";
import { Badge, Button, Checkbox, Panel } from "../components/ui/index.tsx";
import { LicencePanel } from "../components/LicencePanel.tsx";
import { useConfirm } from "../components/ui/confirm.tsx";

/**
 * Loads one read with an opt-in 5 s refresh. Returns the value (null until the first answer), a reload function, and
 * the auto-refresh switch.
 */
export function useRead<T>(read: (dir: string) => Promise<ipc.Outcome<T>>) {
  const app = useApp();
  const dir = app.dir.trim();
  const [value, setValue] = useState<T | null>(null);
  const [auto, setAuto] = useState(false);
  const load = useCallback(async () => {
    if (!dir) return;
    const r = await read(dir);
    if (!r.ok) { app.fail(r.error); setAuto(false); return; } // stop polling a gateway that does not answer
    setValue(r.value);
  }, [dir]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    if (!auto) return;
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  }, [auto, load]);
  return { dir, value, load, auto, setAuto };
}

/** Refresh controls shared by the gateway pages (also Insight.tsx). */
export function Controls({ auto, setAuto, load }: { auto: boolean; setAuto: (v: boolean) => void; load: () => Promise<void> }) {
  return (
    <div className="flex items-center gap-3">
      <Checkbox label="Refresh every 5 s" hint="Reads the gateway again every 5 seconds while this page is open." checked={auto} onChange={setAuto} />
      <Button onClick={() => void load()}>Refresh</Button>
    </div>
  );
}

export const NO_DIR = "Open a gateway's setup folder on the Setup page first; this page reads that gateway's admin API on this computer.";

/** One number with its label. */
export function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="flex min-w-[150px] flex-1 flex-col gap-1 rounded-xl border border-line bg-panel p-4">
      <span className="text-xs font-medium text-muted">{label}</span>
      <span className="text-2xl font-bold tracking-tight">{value}</span>
      {sub && <span className="text-xs text-muted">{sub}</span>}
    </div>
  );
}

/**
 * Tokens per hour as bars, oldest left. One series in the accent colour, so no legend; each bar has a hover title and
 * the numbers are in a table for screen readers. SVG attributes only, no inline style (the CSP has no 'unsafe-inline').
 */
function HourBars({ hours }: { hours: ipc.UsageHour[] }) {
  const W = 720, H = 140, gap = 2;
  const max = Math.max(1, ...hours.map((h) => h.tokens));
  const bw = hours.length ? (W - gap * (hours.length - 1)) / hours.length : W;
  return (
    <figure className="relative m-0 flex flex-col gap-2">
      <svg viewBox={`0 0 ${W} ${H + 18}`} className="h-auto w-full" role="img" aria-label="Tokens per hour, last 24 hours">
        <line x1="0" x2={W} y1={H} y2={H} className="stroke-line" strokeWidth="1" />
        {hours.map((h, i) => {
          const bh = h.tokens > 0 ? Math.max(3, (h.tokens / max) * (H - 6)) : 0;
          const x = i * (bw + gap);
          return (
            <g key={h.start}>
              {/* A full-height hit target, so a hover works on short bars too. */}
              <rect x={x} y={0} width={bw} height={H} className="fill-transparent hover:fill-hover">
                <title>{`${localTime(h.start)}: ${h.tokens} tokens, ${h.requests} requests`}</title>
              </rect>
              {bh > 0 && <rect x={x} y={H - bh} width={bw} height={bh} rx={Math.min(4, bw / 2)} className="pointer-events-none fill-accent" />}
            </g>
          );
        })}
        {hours.length > 0 && <text x="0" y={H + 14} className="fill-muted text-[11px]">{localTime(hours[0].start).slice(11, 16)}</text>}
        {hours.length > 0 && <text x={W} y={H + 14} textAnchor="end" className="fill-muted text-[11px]">now</text>}
      </svg>
      {/* sr-only on a wrapper: a <table> ignores the 1 px height and would still make the page taller. */}
      <div className="sr-only"><table>
        <caption>Tokens per hour</caption>
        <thead><tr><th>Hour</th><th>Tokens</th><th>Requests</th></tr></thead>
        <tbody>{hours.map((h) => <tr key={h.start}><td>{localTime(h.start)}</td><td>{h.tokens}</td><td>{h.requests}</td></tr>)}</tbody>
      </table></div>
    </figure>
  );
}

/** What each node action does, for its confirmation (NIST AC-3: the operator sees the effect before it happens). */
const NODE_ACTIONS: { state: "draining" | "quarantined" | "ready"; label: string; effect: string }[] = [
  { state: "draining", label: "Drain", effect: "It finishes the work it has but gets no new work." },
  { state: "quarantined", label: "Quarantine", effect: "It gets no work at all until you set it ready again." },
  { state: "ready", label: "Ready", effect: "Drain and quarantine are cleared, and it gets work again." },
];

export function OverviewPage() {
  const app = useApp();
  const ask = useConfirm();
  const { dir, value: o, load, auto, setAuto } = useRead(ipc.gatewayOverview);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  // Admin actions ported from the website (redesign R2b step 1). Each asks first; the gateway audits it.
  const rebalance = async () => {
    if (!(await ask({ title: "Rebalance the nodes?", body: "The gateway puts every node in the cluster its memory fits and removes nodes that have sent no heartbeat for a long time. Running jobs keep going.", yes: "Rebalance" }))) return;
    const r = await ipc.gatewayRebalance(dir);
    if (!r.ok) return app.fail(r.error);
    app.say(r.value.length === 0 ? "Rebalanced: every node was already in the right cluster." : `Rebalanced: ${r.value.map((m) => `${m.node} from ${m.from || "none"} to ${m.to}`).join("; ")}.`);
    await load();
  };
  const setState = async (node: string, a: (typeof NODE_ACTIONS)[number]) => {
    if (!(await ask({ title: `${a.label} ${node}?`, body: a.effect, yes: a.label }))) return;
    const r = await ipc.setNodeState(dir, node, a.state);
    if (!r.ok) return app.fail(r.error);
    app.say(`${node}: ${a.state}.`);
    await load();
  };
  const online = o ? o.nodes.filter((n) => n.online).length : 0;
  const tokens = o ? o.hours.reduce((a, h) => a + h.tokens, 0) : 0;
  const requests = o ? o.hours.reduce((a, h) => a + h.requests, 0) : 0;
  return (
    <>
      <div className="flex flex-wrap justify-end gap-2"><Button onClick={() => void rebalance()}>Rebalance</Button><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      {o && (
        <>
          <div className="flex flex-wrap gap-3">
            <Stat label="Gateway" value={o.version || "-"} sub={`up ${duration(o.uptime_s)}, routing ${o.routing_mode || "-"}`} />
            <Stat label="Nodes online" value={`${online} of ${o.nodes.length}`} sub={`${o.nodes.reduce((a, n) => a + n.inflight, 0)} request(s) in flight`} />
            <Stat label="Tokens, 24 h" value={compact(tokens)} sub={o.replica_only ? "this gateway replica only" : "all replicas"} />
            <Stat label="Requests, 24 h" value={compact(requests)} />
          </div>
          <Panel title="Tokens per hour" note="The last 24 hours, oldest on the left. Hover a bar for its numbers.">
            <HourBars hours={o.hours} />
          </Panel>
          <div className="flex flex-wrap gap-5">
            <Panel title="Nodes" className="min-w-[320px] flex-[2_1_420px]">
              {o.nodes.length === 0 ? <p className="m-0 text-[13px] text-muted">No node is registered.</p> : (
                <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
                  <table className="w-full min-w-[520px] border-collapse text-[13px]">
                    <thead><tr className="bg-well text-left text-xs font-semibold text-muted">
                      <th className="px-4 py-2.5">Node</th><th className="px-4 py-2.5">State</th><th className="px-4 py-2.5">Trust</th><th className="px-4 py-2.5">Models</th><th className="px-4 py-2.5">Actions</th>
                    </tr></thead>
                    <tbody>
                      {o.nodes.map((n, i) => (
                        <tr key={`${n.name}-${i}`} className="border-t border-line">
                          <td className="px-4 py-2.5 font-medium" title={`${n.kind}, last seen ${duration(n.last_seen_s)} ago`}>{n.name || "(no name)"}</td>
                          <td className="px-4 py-2.5"><Badge round tone={n.online ? "ok" : "muted"}>{n.online ? `online, ${n.inflight} busy` : "offline"}</Badge>{n.state && n.state !== "ready" && <span className="ml-1.5"><Badge round tone="warn">{n.state}</Badge></span>}</td>
                          <td className="px-4 py-2.5 text-muted">{n.trust}{n.cluster && <span className="block text-xs">{n.cluster}</span>}</td>
                          <td className="px-4 py-2.5 font-mono text-xs">{n.models.join(", ") || "none"}</td>
                          <td className="px-4 py-2.5"><div className="flex gap-1 whitespace-nowrap">{NODE_ACTIONS.filter((a) => a.state !== (n.state || "ready")).map((a) => (
                            <Button key={a.state} className="px-2 py-0.5 text-xs" onClick={() => void setState(n.name, a)} aria-label={`${a.label} ${n.name}`}>{a.label}</Button>
                          ))}</div></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
            <div className="flex min-w-[240px] flex-[1_1_240px] flex-col gap-5">
            <Panel title="Top models, 24 h" note="Tokens per model on this gateway (ported from the website's admin page).">
              {o.top_models.length === 0 ? <p className="m-0 text-[13px] text-muted">No use yet, or a gateway from before 2026-11-17.</p> : (
                <ol className="m-0 flex list-none flex-col gap-1.5 p-0 text-[13px]">
                  {o.top_models.map((m) => (
                    <li key={m.model} className="flex justify-between gap-3"><span className="font-mono text-xs">{m.model}</span><span>{compact(m.tokens)}</span></li>
                  ))}
                </ol>
              )}
            </Panel>
            <Panel title="Heaviest keys, 24 h">
              {o.top_keys.length === 0 ? <p className="m-0 text-[13px] text-muted">No use yet.</p> : (
                <ol className="m-0 flex list-none flex-col gap-1.5 p-0 text-[13px]">
                  {o.top_keys.map((k) => (
                    <li key={k.key_id} className="flex justify-between gap-3"><span className="font-mono text-xs">{k.key_id}</span><span>{compact(k.tokens)}</span></li>
                  ))}
                </ol>
              )}
            </Panel>
            </div>
          </div>
        </>
      )}
    </>
  );
}

/** Badge tone for a job state. */
export function jobTone(state: string): "ok" | "warn" | "err" | "info" | "muted" {
  if (state === "running") return "info";
  if (state === "done" || state === "completed") return "ok";
  if (state === "failed" || state === "error") return "err";
  if (state === "queued" || state === "cancelled") return "warn";
  return "muted";
}

export function JobsPage() {
  const { dir, value: j, load, auto, setAuto } = useRead(ipc.gatewayJobs);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  return (
    <Panel
      title="Jobs"
      note={j ? `${j.running} running · newest ${j.jobs.length} shown${j.replica_only ? " · this gateway replica only" : ""}` : "Reading the gateway."}
      actions={<Controls auto={auto} setAuto={setAuto} load={load} />}
    >
      {j && j.jobs.length === 0 && <p className="m-0 text-[13px] text-muted">No job yet.</p>}
      {j && j.jobs.length > 0 && (
        <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
          <table className="w-full min-w-[760px] border-collapse text-[13px]">
            <thead><tr className="bg-well text-left text-xs font-semibold text-muted">
              <th className="px-4 py-2.5">Job</th><th className="px-4 py-2.5">State</th><th className="px-4 py-2.5">Stage</th><th className="px-4 py-2.5">Model</th>
              <th className="px-4 py-2.5">Progress</th><th className="px-4 py-2.5">Key</th><th className="px-4 py-2.5">Age</th>
            </tr></thead>
            <tbody>
              {j.jobs.map((x) => (
                <tr key={x.id} className="border-t border-line">
                  <td className="px-4 py-2.5 font-mono text-xs" title={`tier ${x.tier}, trust ${x.trust}`}>{x.id}</td>
                  <td className="px-4 py-2.5"><Badge round tone={jobTone(x.state)}>{x.state || "-"}</Badge></td>
                  <td className="px-4 py-2.5 text-muted">{x.stage}</td>
                  <td className="px-4 py-2.5 font-mono text-xs">{x.model}</td>
                  <td className="px-4 py-2.5">
                    <progress className="h-1.5 w-24 align-middle accent-accent" max={1} value={x.progress} aria-label={`job ${x.id} progress`} />
                    <span className="ml-2 text-xs text-muted">{Math.round(x.progress * 100)}%{x.state === "running" && x.eta_s > 0 ? `, ${duration(x.eta_s)} left` : ""}</span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-xs">{x.owner_key_id}</td>
                  <td className="px-4 py-2.5 text-muted">{duration(x.age_s)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function AuditPage() {
  const { dir, value: a, load, auto, setAuto } = useRead(ipc.gatewayAudit);
  const [only, setOnly] = useState<"all" | "change" | "denied" | "federation">("all");
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  const events = a ? a.events.filter((e) => only === "all" || e.kind === only) : [];
  return (
    <Panel
      title="Audit log"
      note={a ? `${a.events.length} event(s) kept by the gateway${a.replica_only ? ", this replica only" : ""}. Refused requests show the path the caller sent, as plain text.` : "Reading the gateway."}
      actions={<Controls auto={auto} setAuto={setAuto} load={load} />}
    >
      <div role="radiogroup" aria-label="Show" className="flex flex-wrap gap-2">
        {(["all", "change", "denied", "federation"] as const).map((k) => (
          <Button key={k} role="radio" aria-checked={only === k} variant={only === k ? "primary" : "default"} onClick={() => setOnly(k)}>
            {k === "all" ? "All" : k === "change" ? "Changes" : k === "denied" ? "Refused" : "Federation"}
          </Button>
        ))}
      </div>
      {a && events.length === 0 && <p className="m-0 text-[13px] text-muted">No event of this kind.</p>}
      {events.length > 0 && (
        <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
          <table className="w-full min-w-[760px] border-collapse text-[13px]">
            <thead><tr className="bg-well text-left text-xs font-semibold text-muted">
              <th className="px-4 py-2.5">When</th><th className="px-4 py-2.5">Kind</th><th className="px-4 py-2.5">Request</th>
              <th className="px-4 py-2.5">Status</th><th className="px-4 py-2.5">Key</th><th className="px-4 py-2.5">From</th>
            </tr></thead>
            <tbody>
              {events.map((e, i) => (
                <tr key={`${e.at}-${i}`} className="border-t border-line">
                  <td className="whitespace-nowrap px-4 py-2.5 text-muted">{localTime(e.at)}</td>
                  <td className="px-4 py-2.5"><Badge round tone={e.kind === "denied" ? "warn" : e.kind === "change" ? "info" : "muted"}>{e.kind === "denied" ? "refused" : e.kind}</Badge></td>
                  <td className="max-w-[340px] break-all px-4 py-2.5 font-mono text-xs">{e.method} {e.path}{e.subject ? ` (${e.subject})` : ""}</td>
                  <td className="px-4 py-2.5">{e.status || "-"}</td>
                  <td className="px-4 py-2.5 font-mono text-xs">{e.key_id || "-"}</td>
                  <td className="px-4 py-2.5 font-mono text-xs" title={e.replica ? `recorded by ${e.replica}` : undefined}>{e.ip || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

/** Badge tone for a tool call outcome. */
function outcomeTone(o: string): "ok" | "warn" | "err" | "muted" {
  if (o === "ok") return "ok";
  if (o === "refused" || o === "rejected" || o === "expired") return "warn";
  if (o === "error" || o === "tool_error") return "err";
  return "muted";
}

export function ToolsPage() {
  const { dir, value: t, load, auto, setAuto } = useRead(ipc.gatewayTools);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      {t && (
        <>
          <div className="flex flex-wrap gap-3">
            <Stat label="Tool calls" value={compact(t.calls)} sub={`since ${localTime(t.since)}`} />
            <Stat label="Tool errors" value={compact(t.tool_errors)} />
            <Stat label="Refused" value={compact(t.refused)} sub="by policy or approval" />
          </div>
          <Panel title="Per tool" note="Counts and timings only; the gateway keeps no call arguments here.">
            {t.tools.length === 0 ? <p className="m-0 text-[13px] text-muted">No tool has been called yet.</p> : (
              <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
                <table className="w-full min-w-[760px] border-collapse text-[13px]">
                  <thead><tr className="bg-well text-left text-xs font-semibold text-muted">
                    <th className="px-4 py-2.5">Tool</th><th className="px-4 py-2.5">Kind</th><th className="px-4 py-2.5">Calls</th><th className="px-4 py-2.5">OK</th>
                    <th className="px-4 py-2.5">Errors</th><th className="px-4 py-2.5">Refused</th><th className="px-4 py-2.5">Approvals</th><th className="px-4 py-2.5">Avg / max</th><th className="px-4 py-2.5">Last</th>
                  </tr></thead>
                  <tbody>
                    {t.tools.map((x) => (
                      <tr key={x.tool} className="border-t border-line">
                        <td className="px-4 py-2.5 font-mono text-xs" title={x.toolkit}>{x.tool}</td>
                        <td className="px-4 py-2.5 text-muted">{x.kind || "-"}</td>
                        <td className="px-4 py-2.5">{x.calls}</td>
                        <td className="px-4 py-2.5">{x.ok}</td>
                        <td className="px-4 py-2.5">{x.tool_errors > 0 ? <Badge round tone="err">{x.tool_errors}</Badge> : 0}</td>
                        <td className="px-4 py-2.5">{x.refused > 0 ? <Badge round tone="warn">{x.refused}</Badge> : 0}</td>
                        <td className="px-4 py-2.5 text-muted">{x.approved} yes, {x.rejected} no, {x.expired} expired</td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-muted">{x.avg_ms} / {x.max_ms} ms</td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-muted">{localTime(x.last_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
          <Panel title="Newest calls">
            {t.recent.length === 0 ? <p className="m-0 text-[13px] text-muted">No call yet.</p> : (
              <ol className="m-0 flex list-none flex-col gap-1 p-0 text-[13px]">
                {t.recent.slice(0, 100).map((r, i) => (
                  <li key={`${r.at}-${i}`} className="flex flex-wrap items-center gap-3 border-t border-line py-1.5 first:border-t-0">
                    <span className="w-[150px] text-muted">{localTime(r.at)}</span>
                    <span className="min-w-[140px] font-mono text-xs">{r.tool}</span>
                    <Badge round tone={outcomeTone(r.outcome)}>{r.outcome || "-"}</Badge>
                    <span className="text-muted">{r.ms} ms</span>
                    {r.source && <span className="text-xs text-muted">from {r.source}</span>}
                  </li>
                ))}
              </ol>
            )}
          </Panel>
        </>
      )}
    </>
  );
}

/** Human label for a licence detection source (ADR-046). Unknown source is shown as-is. */
function licenceSourceLabel(src: string): string {
  const map: Record<string, string> = {
    "umd": "signed UMD",
    "nexus-component": "NEXUS component",
    "weight-metadata": "weight metadata",
    "none": "none",
  };
  return map[src] ?? (src || "none");
}

/** Render the additive licence detection for one catalog row (fail-closed: unknown = refused unless allowed). */
function LicenceCell({ m }: { m: ipc.CatalogModel }) {
  const d = m.licence_detection;
  const declared = (m.licence || "").trim();
  if (!d && !declared) {
    return <span className="text-muted" title="No declared licence and no detection record (treated as unknown by the gateway).">unknown</span>;
  }
  const id = d?.id || declared || "unknown";
  const unknown = d ? d.unknown : (id === "" || id === "unknown");
  const src = d ? licenceSourceLabel(d.source) : (declared ? "declared" : "none");
  const title = d
    ? `id: ${d.id || "unknown"}; source: ${d.source || "none"}; declared: ${d.declared || declared || "(none)"}${d.reason ? `; reason: ${d.reason}` : ""}`
    : `declared: ${declared || "(none)"} (no detection record from this gateway)`;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5" title={title}>
      <Badge round tone={unknown ? "warn" : "ok"}>{id || "unknown"}</Badge>
      <span className="text-xs text-muted">from {src}</span>
    </span>
  );
}

export function CatalogPage() {
  const { dir, value: c, load, auto, setAuto } = useRead(ipc.gatewayModels);
  if (!dir) return <Panel title="No setup folder open" note={NO_DIR} />;
  return (
    <>
      <Panel
        title="Allowed models"
        note={c ? (c.enabled
          ? `Nodes may serve only these models, checked by digest. Automatic pulls are ${c.auto_provision ? "on" : "off"}.${c.allowed_sources.length ? ` Sources: ${c.allowed_sources.join(", ")}.` : ""} Licence is fail-closed: a model with an unknown or disallowed licence is refused before routing.`
          : "No catalog is set on this gateway, so any model a node offers can be used.") : "Reading the gateway."}
        actions={<Controls auto={auto} setAuto={setAuto} load={load} />}
      >
        {c && c.models.length > 0 && (
          <div className="-mx-[18px] -mb-[18px] overflow-x-auto border-t border-line">
            <table className="w-full min-w-[860px] border-collapse text-[13px]">
              <thead><tr className="bg-well text-left text-xs font-semibold text-muted">
                <th className="px-4 py-2.5">Model</th><th className="px-4 py-2.5">Licence</th><th className="px-4 py-2.5">Size</th><th className="px-4 py-2.5">Source</th>
                <th className="px-4 py-2.5">Pull</th><th className="px-4 py-2.5">Digest</th>
              </tr></thead>
              <tbody>
                {c.models.map((m) => (
                  <tr key={m.name} className="border-t border-line">
                    <td className="px-4 py-2.5 font-mono text-xs">{m.name}</td>
                    <td className="px-4 py-2.5"><LicenceCell m={m} /></td>
                    <td className="px-4 py-2.5 text-muted">{m.vram_gb ? `${m.vram_gb} GB` : "-"}</td>
                    <td className="px-4 py-2.5 text-muted">{m.source}</td>
                    <td className="px-4 py-2.5">{m.auto_provision ? <Badge round tone="info">automatic</Badge> : <span className="text-muted">manual</span>}</td>
                    <td className="max-w-[220px] truncate px-4 py-2.5 font-mono text-xs" title={m.digest}>{m.digest}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {c && (
        <Panel title="Pulls in progress">
          {c.provisioning.length === 0 ? <p className="m-0 text-[13px] text-muted">No model is being pulled onto a node.</p> : (
            <ul className="m-0 flex list-none flex-col gap-1 p-0 text-[13px]">
              {c.provisioning.map((p) => <li key={`${p.peer_id}-${p.model}`}><span className="font-mono text-xs">{p.model}</span> <span className="text-muted">onto node {p.peer_id}</span></li>)}
            </ul>
          )}
        </Panel>
      )}
      <LicencePanel models={c?.models.map((m) => ({ id: m.name, licence: m.licence_detection?.id || m.licence || "" }))} />
    </>
  );
}
