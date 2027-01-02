/**
 * pages/Network.tsx -- redesign R6, the Network page (G-13 of docs/restructure/desktop-visibility-and-redesign.md).
 *
 * Purpose: two questions, by role.
 *  1. Node and Both: "which gateway does my node work for, how does it reach it, and is it joined?" From `.env`
 *     (core network.rs) and the node's own loopback status: the gateway's id and address, whether it is on this
 *     computer or reached through the relay, how its certificate is checked, and the node's joined state.
 *  2. Gateway and Both: a map of where this gateway sits: the hub it is a member of (if any), this gateway, the member
 *     gateways it is the hub for (if any), and its nodes grouped by cluster, online or not. Built from the two admin
 *     reads the Overview and Federation pages already use; nothing new is asked of the gateway.
 * The direct or relayed path of each connection is on the Connectivity page, linked from here. Below are the cards of
 * what this computer offers to the network, among them the benchmark provider (BenchProvider.tsx).
 * Trust boundary: every value comes from Rust (ipc.ts), shape-checked or cleaned there. Names and ids were written by
 * operators of other gateways and nodes, so everything is rendered as React text only (CWE-79); states map to fixed
 * badge tones.
 * Security: the link and the map are read-only (the Federation and Nodes pages hold the controls, each confirmed).
 * Automatic refresh is opt-in, 5 s apart, and stops when the page closes (CWE-400). Layout uses classes only, never
 * inline styles (the CSP has no 'unsafe-inline').
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts, view.ts and the shared helpers of Gateway.tsx.
 */
import type { ReactNode } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { duration, type PageId } from "../view.ts";
import { Badge, Button, Panel } from "../components/ui/index.tsx";
import { Controls, useRead } from "./Gateway.tsx";
import { BenchProvider } from "../components/BenchProvider.tsx";
import { ProviderCapacityCard } from "../components/ProviderCapacityCard.tsx";
import { MarketplaceCard } from "../components/MarketplaceCard.tsx";
import { SandboxTimelineCard } from "../components/SandboxTimelineCard.tsx";

const NO_SETUP = "Open this computer's setup folder on the Setup page first; this page reads that setup.";

/** One label and value row. */
function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-t border-line py-2 text-[13px] first:border-t-0">
      <span className="w-48 shrink-0 text-muted">{label}</span>
      <span className="min-w-0 break-all">{children}</span>
    </div>
  );
}

/** The Network page. `go` opens another page (Connectivity, Federation, Nodes). */
export function NetworkPage({ go }: { go: (p: PageId) => void }) {
  const app = useApp();
  if (!app.dir.trim()) return <Panel title="No setup folder open" note={NO_SETUP} />;
  return (
    <>
      {app.role !== "gateway" && <NodeLinkPanel go={go} />}
      {app.role !== "node" && <GatewayMap go={go} />}
      <BenchProvider />
      <ProviderCapacityCard />
      <MarketplaceCard />
      <SandboxTimelineCard />
    </>
  );
}

/** Words for how the gateway's certificate is checked. */
function tlsWords(l: ipc.NodeLink): [ "ok" | "warn" | "muted", string] {
  switch (l.tls) {
    case "pin": return ["ok", `pinned fingerprint ${l.pin_short}…`];
    case "ca": return ["ok", "checked against the CA file setup saved"];
    case "system": return ["ok", "checked against this system's trusted certificates"];
    case "none": return ["warn", "plain http: no certificate check"];
    default: return ["muted", "unknown"];
  }
}

/** The node's gateway link and joined state. */
function NodeLinkPanel({ go }: { go: (p: PageId) => void }) {
  const app = useApp();
  const { value: v, load, auto, setAuto } = useRead(ipc.nodeLink);
  if (!v) return null;
  const l = v.link;
  if (!l.has_node) {
    return <Panel title="This setup runs no node" note="It was set up as a gateway only, so there is no node link to show. Run Setup again with the role Both or Node to add one." />;
  }
  const [tone, words] = tlsWords(l);
  const joined = v.node?.registered;
  return (
    <>
      <div className="flex justify-end"><Controls auto={auto} setAuto={setAuto} load={load} /></div>
      <Panel
        title="The gateway your node works for"
        note={app.role === "both" ? "This computer runs both, so your node works for the gateway in this same setup." : "Your node dials this gateway, proves who it is, and takes jobs from it. Only this gateway can send it work."}
      >
        <div className="flex flex-col">
          <Row label="Joined">
            {v.node ? (
              <Badge round tone={joined ? "ok" : "warn"}>{joined ? "joined, taking jobs" : "not joined yet: waiting for the gateway, or for its owner's approval"}</Badge>
            ) : <span className="text-muted">{v.node_error}</span>}
          </Row>
          <Row label="Gateway">{l.gateway_id ? <span className="font-mono text-xs">{l.gateway_id}</span> : "-"}</Row>
          <Row label="Address the node dials">{l.address ? <span className="font-mono text-xs">{l.address}</span> : "-"}</Row>
          <Row label="How it gets there">
            {l.path === "remote"
              ? <>another computer's gateway, through this setup's relay container (<button type="button" className="cursor-pointer text-accent underline" onClick={() => go("connectivity")}>Connectivity</button> shows the path)</>
              : "on this computer, inside this setup's internal network"}
          </Row>
          <Row label="Gateway certificate"><Badge round tone={tone}>{words}</Badge></Row>
          <Row label="Node">
            {l.node_name || "-"}{l.node_scale > 1 ? ` (${l.node_scale} node containers)` : ""}
            {v.node && <span className="text-muted"> · id <span className="font-mono text-xs">{v.node.peer_id}</span> · version {v.node.version}</span>}
          </Row>
        </div>
        {l.notes.length > 0 && (
          <ul className="m-0 list-disc pl-5 text-[13px] text-warn">{l.notes.map((n) => <li key={n}>{n}</li>)}</ul>
        )}
      </Panel>
    </>
  );
}

/** One box on the map. */
function Box({ title, sub, badge, children, accent }: { title: string; sub?: string; badge?: ReactNode; children?: ReactNode; accent?: boolean }) {
  return (
    <div className={`flex min-w-[180px] flex-col gap-1 rounded-xl border p-3 ${accent ? "border-accent bg-accent-soft" : "border-line bg-panel"}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="break-all text-[13px] font-semibold">{title}</span>
        {badge}
      </div>
      {sub && <span className="text-xs text-muted">{sub}</span>}
      {children}
    </div>
  );
}

/** The thin line between two layers of the map. */
const Link = () => <div className="mx-auto h-5 w-px bg-line" aria-hidden="true" />;

/** Where this gateway sits: its hub, itself, its member gateways and its nodes. */
function GatewayMap({ go }: { go: (p: PageId) => void }) {
  const ov = useRead(ipc.gatewayOverview);
  const fed = useRead(ipc.gatewayFederation);
  const o = ov.value;
  const f = fed.value;
  if (!o || !f) return null;
  const load = async () => { await Promise.all([ov.load(), fed.load()]); };
  // Nodes grouped by cluster, the ones without a cluster last.
  const clusters = new Map<string, ipc.StatusNode[]>();
  for (const n of o.nodes) {
    const k = n.cluster || "";
    clusters.set(k, [...(clusters.get(k) ?? []), n]);
  }
  const groups = [...clusters].sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)));
  const online = o.nodes.filter((n) => n.online).length;
  const members = f.hub?.members ?? [];
  return (
    <>
      <div className="flex justify-end">
        <Controls auto={ov.auto || fed.auto} setAuto={(x) => { ov.setAuto(x); fed.setAuto(x); }} load={load} />
      </div>
      <Panel
        title="Network map"
        note="Where this gateway sits: the hub it shares work with, the member gateways it is the hub for, and its own nodes. The controls are on the Federation and Nodes pages."
        actions={
          <div className="flex gap-2">
            <Button onClick={() => go("federation")}>Open Federation</Button>
            <Button onClick={() => go("nodes")}>Open Nodes</Button>
          </div>
        }
      >
        <div className="flex flex-col" aria-label="Network map" role="group">
          {f.member && (
            <>
              <div className="flex justify-center">
                <Box
                  title={`Hub ${f.member.hub_id || ""}`.trim()}
                  sub={f.member.last_heartbeat_at ? `last heartbeat ${new Date(f.member.last_heartbeat_at).toLocaleString()}` : f.member.hub_url}
                  badge={<Badge round tone={f.member.state === "connected" ? "ok" : f.member.last_error ? "err" : "warn"}>{f.member.state.replace(/_/g, " ") || "unknown"}</Badge>}
                >
                  {f.member.last_error && <span className="text-xs text-err">{f.member.last_error}</span>}
                </Box>
              </div>
              <Link />
            </>
          )}
          <div className="flex justify-center">
            <Box
              accent
              title="This gateway"
              sub={`version ${o.version || "?"} · routing ${o.routing_mode || "?"} · up ${duration(o.uptime_s)}${f.discovery ? ` · advertised in ${f.discovery.directories} director${f.discovery.directories === 1 ? "y" : "ies"}` : ""}`}
              badge={f.hub ? <Badge round tone="info">hub</Badge> : undefined}
            />
          </div>
          {members.length > 0 && (
            <>
              <Link />
              <p className="m-0 text-center text-xs text-muted">Member gateways: {f.hub?.connected ?? 0} of {members.length} connected</p>
              <div className="mt-2 flex flex-wrap justify-center gap-2" aria-label="Member gateways">
                {members.map((m) => (
                  <Box key={m.member_id} title={m.label || `${m.member_id.slice(0, 12)}…`} sub={[m.cluster && `cluster ${m.cluster}`, m.trust, `${m.in_flight} in flight`].filter(Boolean).join(" · ")}
                    badge={<Badge round tone={m.status !== "approved" ? "warn" : m.connected ? "ok" : "muted"}>{m.status !== "approved" ? m.status : m.connected ? "connected" : "offline"}</Badge>} />
                ))}
              </div>
            </>
          )}
          <Link />
          <p className="m-0 text-center text-xs text-muted">{o.nodes.length === 0 ? "No nodes have joined this gateway yet." : `Nodes: ${online} of ${o.nodes.length} online`}</p>
          {groups.map(([cluster, nodes]) => (
            <div key={cluster || "-"} className="mt-2 flex flex-col gap-2">
              {groups.length > 1 && <span className="text-center text-xs font-medium text-muted">{cluster ? `Cluster ${cluster}` : "No cluster"}</span>}
              <div className="flex flex-wrap justify-center gap-2" aria-label={cluster ? `Nodes in cluster ${cluster}` : "Nodes"}>
                {nodes.map((n) => (
                  <Box key={n.name} title={n.name} sub={[n.kind, n.trust, n.inflight ? `${n.inflight} job(s)` : "", n.online ? "" : `seen ${duration(n.last_seen_s)} ago`].filter(Boolean).join(" · ")}
                    badge={<Badge round tone={n.online ? (n.state === "draining" ? "warn" : "ok") : "muted"}>{n.online ? (n.state === "draining" ? "draining" : "online") : "offline"}</Badge>} />
                ))}
              </div>
            </div>
          ))}
        </div>
        {o.replica_only && <p className="m-0 text-xs text-muted">This gateway runs more than one replica without shared state, so the nodes shown are the ones this replica sees.</p>}
      </Panel>
    </>
  );
}
