/**
 * pages/Connectivity.tsx -- the Connectivity page (ADR-026 phase 5, docs/features/nat-traversal-design.md 4.9):
 * "Can others reach me?" (the NAT check), this setup's relays and rendezvous services, and what its connectivity
 * agents report: the relay tunnel, rendezvous registrations, punches, direct and relayed connections, router mapping,
 * and (phase 5b) one row per gateway link: path, round trip, bytes, since when, last upgrade attempt.
 *
 * Trust boundary: everything comes from Rust (ipc.ts): `.env` values passed allow-lists there, log lines and NAT
 * answers are parsed, cut and address-masked there. All of it is rendered as React text only (CWE-79).
 * Security: read-only; nothing here changes the setup (the settings live on the Setup page). The NAT check runs only
 * on a click; the public STUN servers are asked only when the box is ticked, and the box says who then sees the
 * address (decision Q2, CWE-359). The public address is hidden until "Show" is clicked. Automatic refresh is opt-in,
 * every 10 seconds, and stops when the page closes (CWE-400). ADR-032 phase 1: the setup's own STUN servers (Setup page,
 * "Use TandemForge template") are listed and asked by the NAT check. ADR-032 phase 5: the P2P-AI-Stuns row shows the
 * master's signed list, fetched and verified under the pinned root key in Rust (ipc.masterStuns); nothing is fetched
 * when the setup opted out or this release has no master address yet, and the row says which.
 * ADR-026 5b operator statistics (2026-12-07): the relay panel adds quota hits and a per-gateway table from the relay's
 * log; "Services this gateway runs for others" reads the gateway's own counters (GET /v1/admin/reach/stats through
 * Rust, ipc.reachOpStats) on a click only. Counts and gateway ids (hashes of public keys) only, never addresses.
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts.
 */
import { useCallback, useEffect, useState, type ReactNode } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { Badge, Button, Checkbox, Panel } from "../components/ui/index.tsx";

type Tone = "ok" | "warn" | "err" | "info" | "muted";

/** The badge tone and words for a NAT type. */
export function natTone(nat: string): [Tone, string] {
  switch (nat) {
    case "open": return ["ok", "Open"];
    case "cone": return ["ok", "Cone NAT: punching works"];
    case "symmetric": return ["warn", "Symmetric NAT"];
    case "no_udp": return ["err", "No UDP"];
    default: return ["muted", "Unknown"];
  }
}

function When({ at }: { at: string }) {
  if (!at) return null;
  const d = new Date(at);
  return <span className="text-muted"> ({Number.isNaN(d.getTime()) ? at : d.toLocaleString()})</span>;
}

function EventLine({ label, ev, none }: { label: string; ev: ipc.ReachEvent | null; none: string }) {
  return (
    <div className="flex flex-wrap items-center gap-2 text-[13px]">
      <span className="w-40 shrink-0 text-muted">{label}</span>
      {ev ? <><Badge round tone={ev.ok ? "ok" : "warn"}>{ev.ok ? "OK" : "Not now"}</Badge><span>{ev.detail}</span><When at={ev.at} /></>
        : <span className="text-muted">{none}</span>}
    </div>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <div className="flex flex-wrap items-baseline gap-2 text-[13px]"><span className="w-40 shrink-0 text-muted">{label}</span><span>{children}</span></div>;
}

function List({ items, none }: { items: string[]; none: string }) {
  return items.length === 0 ? <span className="text-muted">{none}</span> : <span className="font-mono text-xs">{items.join(", ")}</span>;
}

/**
 * The badge for a path name; anything but the four known names (checked in Rust too) reads "Not known yet".
 * PRC-B-38: `lan` (dialer net=lan) shows a direct path to an address on this network as "LAN" (design section 4.9).
 */
function PathBadge({ path, lan = false }: { path: string; lan?: boolean }) {
  if (lan && (path === "quic" || path === "tcp")) return <Badge round tone="ok">LAN (direct, {path === "quic" ? "QUIC" : "TLS over TCP"})</Badge>;
  switch (path) {
    case "quic": return <Badge round tone="ok">Direct (punched QUIC)</Badge>;
    case "tcp": return <Badge round tone="ok">Direct (TLS over TCP)</Badge>;
    case "turn": return <Badge round tone="info">Through TURN (QUIC)</Badge>;
    case "relay": return <Badge round tone="info">Through the relay</Badge>;
    default: return <span className="text-muted">Not known yet</span>;
  }
}

/** A byte count in B, KiB, MiB or GiB. */
export function bytes(n: number): string {
  const units = ["B", "KiB", "MiB", "GiB"];
  let v = n, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`;
}

/** Phase 5b: one row per gateway this node reached. The id is shortened for the eye and shown whole on hover. */
function Links({ links }: { links: ipc.ReachLink[] }) {
  if (links.length === 0) return null;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-[13px]">
        <thead className="text-muted">
          <tr><th className="pr-3 font-normal">Gateway</th><th className="pr-3 font-normal">Path</th><th className="pr-3 font-normal">Round trip</th><th className="pr-3 font-normal">Sent / received</th><th className="pr-3 font-normal">Connections</th><th className="font-normal">Last upgrade</th></tr>
        </thead>
        <tbody>
          {links.map((l) => (
            <tr key={l.gateway} className="align-top">
              <td className="pr-3 font-mono text-xs" title={l.gateway}>{l.gateway.slice(0, 12)}…<When at={l.since} /></td>
              <td className="pr-3"><PathBadge path={l.path} lan={l.lan} /></td>
              <td className="pr-3">{l.rtt_ms === null ? <span className="text-muted">-</span> : `${l.rtt_ms} ms`}</td>
              <td className="pr-3">{bytes(l.bytes_up)} / {bytes(l.bytes_down)}</td>
              <td className="pr-3">{l.direct} direct, {l.relayed} relayed{l.failed > 0 ? `, ${l.failed} failed` : ""}</td>
              <td>{l.last_upgrade ? <><Badge round tone={l.last_upgrade.ok ? "ok" : "warn"}>{l.last_upgrade.ok ? "OK" : "Not now"}</Badge> {l.last_upgrade.detail}<When at={l.last_upgrade.at} /></> : <span className="text-muted">None yet</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** One agent's state: the gateway's reach-agent or the node's gateway relay. */
function AgentPanel({ title, note, st, gateway }: { title: string; note: string; st: ipc.AgentStatus; gateway: boolean }) {
  return (
    <Panel title={title} note={note}>
      {st.lines === 0 ? <p className="m-0 text-[13px] text-muted">No connectivity lines in this container's log yet. Start the setup, or wait for the first connection.</p> : (
        <div className="flex flex-col gap-2">
          {gateway && <EventLine label="Relay tunnel" ev={st.relay} none="No relay registration seen yet." />}
          {st.rendezvous.map((r) => <EventLine key={r.n} label={`Rendezvous ${r.n}`} ev={r.last} none="" />)}
          {!gateway && <Row label="Path now"><PathBadge path={st.path} /></Row>}
          <Row label={gateway ? "Punch answers" : "Punches"}>{st.punch_ok} worked, {st.punch_failed} did not</Row>
          <EventLine label="Last punch" ev={st.last_punch} none="None yet." />
          <Row label="Connections">{st.direct} direct, {st.relayed} through the relay</Row>
          {st.portmap && <EventLine label="Router mapping" ev={st.portmap} none="" />}
          {!gateway && <Links links={st.links ?? []} />}
        </div>
      )}
    </Panel>
  );
}

/**
 * The volunteer relay this setup offers (setup.sh --offer-relay, 2026-12-07): the pinned URL to hand to gateways behind
 * NAT, and operator counts from the reach-relay log. Counts and gateway counts only; the relay never logs addresses.
 * SECURITY: every value is rendered as React text (escaped, CWE-79); the URL was checked as a pinned URL in Rust.
 */
function RelayOfferPanel({ port, name, st }: { port: number; name: string; st: ipc.RelayOfferStatus | null }) {
  return (
    <Panel title="Relay you offer" note={`The reach-relay container carries other gateways that sit behind NAT. Port ${port} (TCP and UDP) on ${name || "this host"} must be reachable from the internet.`}>
      {!st || st.lines === 0 ? <p className="m-0 text-[13px] text-muted">No relay lines in the reach-relay log yet. Start the setup, or wait a few seconds.</p> : (
        <div className="flex flex-col gap-2">
          <Row label="URL for gateways">{st.url ? <span className="font-mono text-xs break-all">{st.url}</span> : <span className="text-muted">not printed yet</span>}</Row>
          <Row label="Gateways now">{st.gateways} registered ({st.registered} registrations, {st.register_refused} refused)</Row>
          <Row label="Connections">{st.dials_ok} carried, {st.dials_refused} refused, {st.dials_failed} failed</Row>
          <Row label="Traffic">{bytes(st.bytes_up)} to gateways / {bytes(st.bytes_down)} back</Row>
          <Row label="Direct-path help">{st.punches_ok} worked, {st.punches_failed} did not</Row>
          <Row label="Limits reached">{st.quota_hits ?? 0} {st.quota_hits === 1 ? "request" : "requests"} refused at a rate or size limit</Row>
          {(st.top ?? []).length > 0 && <GatewayTable rows={(st.top ?? []).map((g) => ({ gateway: g.gateway, ok: g.dials_ok, refused: 0, failed: 0, bytes_up: g.bytes_up, bytes_down: g.bytes_down, last: "" }))} bytesShown />}
          <EventLine label="Last problem" ev={st.last_problem} none="None." />
        </div>
      )}
    </Panel>
  );
}

/**
 * One row per gateway a service carried or introduced (ADR-026 5b "connections and bytes per gateway"). Gateway ids
 * are shortened for reading; the full id is in the title. SECURITY: React text only (CWE-79).
 */
function GatewayTable({ rows, bytesShown }: { rows: ipc.ServiceGateway[]; bytesShown: boolean }) {
  return (
    <table className="w-full text-[12px]" aria-label="Gateways carried">
      <thead><tr className="text-left text-muted"><th>Gateway</th><th>Worked</th><th>Refused</th><th>Failed</th>{bytesShown && <th>To gateway / back</th>}</tr></thead>
      <tbody>
        {rows.map((g) => (
          <tr key={g.gateway}>
            <td className="font-mono" title={g.gateway}>{g.gateway.slice(0, 12)}...</td>
            <td>{g.ok}</td><td>{g.refused}</td><td>{g.failed}</td>
            {bytesShown && <td>{bytes(g.bytes_up)} / {bytes(g.bytes_down)}</td>}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** One service's counters from the gateway (relay offered in-process, or the rendezvous). */
function ServiceView({ name, s, relay }: { name: string; s: ipc.ServiceStats; relay: boolean }) {
  const ok = Object.entries(s.events).filter(([k]) => k.endsWith(":ok")).reduce((n, [, v]) => n + v, 0);
  return (
    <div className="flex flex-col gap-2">
      <h3 className="m-0 text-[13px] font-semibold">{name}</h3>
      {relay && s.url && <Row label="URL for gateways"><span className="font-mono text-xs break-all">{s.url}</span></Row>}
      {!relay && <Row label="Gateways registered">{s.registered} of at most {s.max_gateways}</Row>}
      <Row label="Worked">{ok} {relay ? "registrations, connections and punch introductions" : "registrations and introductions"}</Row>
      <Row label="Limits reached">{s.quota_hits}</Row>
      {relay && <Row label="Traffic">{bytes(s.bytes_up)} to gateways / {bytes(s.bytes_down)} back</Row>}
      <Row label="Gateways seen">{s.gateways_seen}</Row>
      {s.gateways.length > 0 && <GatewayTable rows={s.gateways} bytesShown={relay} />}
    </div>
  );
}

/**
 * PRC-B-38: the gateway's reach mode (GATEWAY_REACH_MODE, changed on the Gateway settings page) and the settings it
 * turned off. Words come from a fixed list checked in Rust; names are shown as text (React escapes them, CWE-79).
 */
function ReachModeRow({ mode, off }: { mode: string; off: string[] }) {
  const label = mode === "public" ? "Public address only" : mode === "off" ? "Off (no NAT traversal at all)" : "Auto";
  return (
    <div className="mb-3 flex flex-col gap-1">
      <Row label="Reach mode">{label} <span className="text-muted">(GATEWAY_REACH_MODE on the Gateway settings page)</span></Row>
      {off.length > 0 && <Row label="Turned off by it"><List items={off} none="" /></Row>}
    </div>
  );
}

/**
 * "Services this gateway runs for others": the in-process relay (GATEWAY_REACH_RELAY_OFFER) and the HTTPS rendezvous
 * (GATEWAY_REACH_RENDEZVOUS), read from the gateway's admin API on a click only (no polling, CWE-400).
 */
function OperatorStatsPanel({ dir }: { dir: string }) {
  const [st, setSt] = useState<ipc.ReachOpStats | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const read = async () => {
    setBusy(true);
    const r = await ipc.reachOpStats(dir);
    setBusy(false);
    if (!r.ok) { setErr(r.error); setSt(null); return; }
    setErr(""); setSt(r.value);
  };
  return (
    <Panel
      title="Services this gateway runs for others"
      note="Counts from the gateway itself for the relay it offers inside the gateway and the rendezvous it serves: what worked, limits reached, and the busiest gateways. Counts only; no addresses are kept."
      actions={<Button disabled={busy} onClick={() => void read()}>{busy ? "Reading..." : st ? "Read again" : "Read statistics"}</Button>}
    >
      {err && <p className="m-0 text-[13px] text-muted">{err}</p>}
      {!err && !st && <p className="m-0 text-[13px] text-muted">Needs this setup's gateway running. Nothing is read until you click.</p>}
      {st && st.mode && <ReachModeRow mode={st.mode} off={st.mode_off} />}
      {st && !st.relay_offer && !st.rendezvous && <p className="m-0 text-[13px] text-muted">This gateway runs neither service. Turn on GATEWAY_REACH_RELAY_OFFER or GATEWAY_REACH_RENDEZVOUS on the Gateway settings page to help gateways behind NAT.</p>}
      {st && (st.relay_offer || st.rendezvous) && (
        <div className="flex flex-col gap-4">
          {st.since && <Row label="Counting since">{st.since}</Row>}
          {st.relay_offer && <ServiceView name="Relay (inside the gateway)" s={st.relay_offer} relay />}
          {st.rendezvous && <ServiceView name="Rendezvous" s={st.rendezvous} relay={false} />}
        </div>
      )}
    </Panel>
  );
}

function NatFamilyView({ name, f }: { name: string; f: ipc.NatFamily }) {
  const [shown, setShown] = useState(false);
  const [tone, words] = natTone(f.nat);
  return (
    <div className="flex flex-col gap-1.5 border-t border-line pt-3 first:border-t-0 first:pt-0">
      <div className="flex flex-wrap items-center gap-2 text-[13px]"><span className="w-40 shrink-0 font-medium">{name}</span><Badge round tone={tone}>{words}</Badge></div>
      <p className="m-0 text-[13px]">{f.meaning}</p>
      {f.mapped && (
        <Row label="Public address">
          {shown ? <span className="font-mono text-xs">{f.mapped}</span> : <Button onClick={() => setShown(true)}>Show</Button>}
        </Row>
      )}
      {f.servers.map((s) => (
        <Row key={s.server} label={s.server}>{s.answered ? `answered in ${s.rtt_ms} ms` : s.error || "no answer"}</Row>
      ))}
    </div>
  );
}

/** ADR-037: where the setup's STUN list came from, in words (exported for the view tests). */
export function stunSource(mode: string): string {
  switch (mode) {
    case "public": return "Public servers (Google, Cloudflare, Nextcloud), the default. They see this computer's public address.";
    case "custom": return "Your own list.";
    case "off": return "Off: no STUN server is asked; relays only.";
    default: return "Set up before public STUN became the default: the list below as it was saved.";
  }
}

/** The P2P-AI-Stuns row's text for a state other than "ok" (exported for the view tests). */
export function stunsNote(m: ipc.MasterStuns | null): string {
  if (!m) return "Checking...";
  switch (m.state) {
    case "opted_out": return "Not asked: master gateway sharing is off (the default; turn it on in the Setup page, Connectivity group). STUN still works through the servers above.";
    case "dormant": return "None published yet. When the P2P-AI master gateway is live, the P2P-AI-Stuns servers it lists (signed, checked to answer) appear here to pick from (ADR-032).";
    case "error": return `Not shown: ${m.error}.`;
    default: return m.servers.length === 0 ? "The master lists no P2P-AI-Stuns server right now." : "";
  }
}

/** The P2P-AI-Stuns row: the verified servers, project-run ones marked, or why there are none. */
function StunsRow({ m }: { m: ipc.MasterStuns | null }) {
  const note = stunsNote(m);
  if (note || !m) return <span className="text-muted">{note}</span>;
  return (
    <span className="flex flex-col gap-1">
      <span className="flex flex-wrap gap-2">
        {m.servers.map((x) => (
          <span key={`${x.host}:${x.port}`} className="flex items-center gap-1">
            <span className="font-mono text-xs">{x.host}:{x.port}</span>
            <Badge round tone={x.operator === "project" ? "ok" : "info"}>{x.operator === "project" ? "Project" : "Volunteer"}</Badge>
          </span>
        ))}
      </span>
      <span className="text-xs text-muted">Signed by the master ({m.registry}), checked against the key built into this app. Add them on the Setup page with Use P2P-AI-Stuns.</span>
    </span>
  );
}

export function ConnectivityPage() {
  const app = useApp();
  const dir = app.dir.trim();
  const [st, setSt] = useState<ipc.ReachStatus | null>(null);
  const [nat, setNat] = useState<ipc.NatReport | null>(null);
  const [usePublic, setUsePublic] = useState(false);
  const [checking, setChecking] = useState(false);
  const [auto, setAuto] = useState(false);
  const [stuns, setStuns] = useState<ipc.MasterStuns | null>(null);

  const load = useCallback(async () => {
    if (!dir) return;
    const r = await ipc.reachStatus(dir);
    if (!r.ok) { app.fail(r.error); return; }
    setSt(r.value);
  }, [dir]);

  useEffect(() => { void load(); }, [load]);
  // The master's list is read once per page visit (it is valid for an hour); errors stay in the row, not a toast.
  useEffect(() => {
    if (!dir) return;
    void ipc.masterStuns(dir).then((r) => setStuns(r.ok ? r.value : { state: "error", registry: "", servers: [], expires_at: 0, error: "the check could not run", preset: "" }));
  }, [dir]);
  // SECURITY: opt-in polling, 10 s apart, cleared when the page closes or the box is unticked (CWE-400).
  useEffect(() => {
    if (!auto) return;
    const t = setInterval(() => { void load(); }, 10000);
    return () => clearInterval(t);
  }, [auto, load]);

  const check = async () => {
    setChecking(true);
    const r = await ipc.natCheck(dir, usePublic);
    setChecking(false);
    if (!r.ok) { app.fail(r.error); return; }
    setNat(r.value);
  };

  if (!dir) return <Panel title="No setup folder open" note="Open a setup folder on the Setup page first; this page shows its connectivity." />;
  if (!st) return null;
  const s = st.setup;
  const any = s.gateway_relay !== "" || s.gateway_rendezvous.length > 0 || s.node_relays.length > 0;

  return (
    <>
      <Panel
        title="Can others reach me?"
        note="Asks STUN servers which public address and port this computer's Docker network gets, the same path the connectivity agent uses. Nothing is changed."
        actions={<div className="flex items-center gap-3">
          <Checkbox label="Also ask public STUN servers" hint="Google and Cloudflare then see this computer's public address. Off unless you tick it." checked={usePublic} onChange={setUsePublic} />
          <Button variant="primary" disabled={checking || (st.stun.length === 0 && !usePublic)} onClick={() => void check()}>{checking ? "Checking..." : "Check now"}</Button>
        </div>}
      >
        {st.stun.length === 0 && !usePublic && <p className="m-0 text-[13px] text-muted">This setup has no relay (a relay is also a STUN server) and no STUN servers of its own. Add STUN servers on the Setup page (Use TandemForge template fills in four public ones), or tick the box to ask the public servers this once.</p>}
        {st.stun.length > 0 && <Row label="STUN servers"><List items={st.stun} none="" /></Row>}
        {nat && <div className="mt-3 flex flex-col gap-3"><NatFamilyView name="IPv4" f={nat.ipv4} /><NatFamilyView name="IPv6" f={nat.ipv6} /></div>}
      </Panel>

      <Panel
        title="This setup's connectivity"
        note="Relays carry traffic when no direct path works; rendezvous services only help two sides find each other. Change them on the Setup page."
        actions={<div className="flex items-center gap-3"><Checkbox label="Refresh every 10 s" hint="Reads the agents' logs again every 10 seconds while this page is open." checked={auto} onChange={setAuto} /><Button onClick={() => void load()}>Refresh</Button></div>}
      >
        {!any ? <p className="m-0 text-[13px] text-muted">No relay or rendezvous is set up: this computer connects with forwarded ports or on the LAN only. Pick a relay on the Setup page to need no port forwarding.</p> : (
          <div className="flex flex-col gap-2">
            {(s.gateway_relay || s.gateway_rendezvous.length > 0) && <>
              <Row label="Gateway relay">{s.gateway_relay ? <span className="font-mono text-xs">{s.gateway_relay}</span> : <span className="text-muted">none</span>}</Row>
              <Row label="Gateway rendezvous"><List items={s.gateway_rendezvous} none="none" /></Row>
              {s.reach_name && <Row label="Name nodes dial"><span className="font-mono text-xs">{s.reach_name}</span></Row>}
            </>}
            {s.node_relays.length > 0 && <>
              <Row label="Node's gateway relays"><List items={s.node_relays} none="none" /></Row>
              <Row label="Node's rendezvous"><List items={s.node_rendezvous} none="none" /></Row>
            </>}
            <Row label="Router mapping">Not used: the agent runs behind Docker's own NAT. It comes with the app's built-in agent.</Row>
          </div>
        )}
      </Panel>

      <Panel
        title="STUN servers for this setup"
        note="The connectivity agent asks these for this computer's public address, beside the relays. They work with or without the P2P-AI master gateway. Change them on the Setup page, Connectivity group."
      >
        <div className="flex flex-col gap-2">
          <Row label="Source">{stunSource(s.stun_mode)}</Row>
          <Row label="Asked now"><List items={s.stun} none="none: relays only" /></Row>
          <Row label="P2P-AI-Stuns"><StunsRow m={stuns} /></Row>
        </div>
      </Panel>

      {st.gateway && <AgentPanel title="Gateway's connectivity agent" note="The reach-agent container: it keeps this gateway reachable through the relay and answers punch requests." st={st.gateway} gateway />}
      {s.relay_offer_port > 0 && <RelayOfferPanel port={s.relay_offer_port} name={s.relay_offer_name} st={st.relay_offer} />}
      {app.role !== "node" && <OperatorStatsPanel dir={dir} />}
      {st.node && <AgentPanel title="Node's way to its gateway" note="The gateway-relay container: it connects this node to a gateway behind NAT, directly when a punch works." st={st.node} gateway={false} />}
    </>
  );
}
