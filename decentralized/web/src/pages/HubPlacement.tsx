// File: decentralized/web/src/pages/HubPlacement.tsx
// Purpose: the Project placement card of the Federation Hub page (Admin tab, slice 7h): how the federation hub spreads the
//   active projects of every site over its member gateways (federation-design.md section 9.4), from the hub's own
//   GET /v1/admin/federation/placement as the gateway reads it, plus a "what if" view: how the same pool would split a
//   different number of projects, computed by the gateway with the TypeScript mirror of the hub's placement function.
// Inputs: the hub view (GET /v1/admin/hub) and the signed-in Api (admin key). Outputs: rendered text only; read-only.
// Security controls: counts only (the hub never shows project pseudonyms, and nothing here asks for them); member labels
//   come from other operators and are rendered by React as text (CWE-79); the project count is checked here and again by
//   the gateway (1-2000, CWE-20, CWE-400). Placement is advice plus a routing preference: it never moves data or keys.
import { useState } from "react";
import { Api, ApiError, type HubInfo, type WhatIf } from "../api";
import { PROJECT_COUNTS, ChoiceInput } from "../choices";

const pct = (x: number) => `${Math.round(x * 100)}%`;
const fmt = (x: number) => (Number.isInteger(x) ? String(x) : x.toFixed(2));

/** Checks the "what if" project count. Pure, unit tested. @returns an error text, or "" when it is a whole number 1-2000. */
export function whatIfError(v: string): string {
  return /^\d{1,4}$/.test(v.trim()) && Number(v) >= 1 && Number(v) <= 2000 ? "" : "Enter a whole number of projects from 1 to 2000.";
}

export function HubPlacement({ api, hub }: { api: Api; hub: HubInfo }) {
  const [n, setN] = useState(""); const [w, setW] = useState<WhatIf | null>(null); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  if (!hub.configured || !hub.ok) return null;
  const p = hub.placement;
  const name = (id: string) => { const m = hub.members?.find((x) => x.member_id === id); return m?.label || id.slice(0, 12) + "…"; };
  const run = (ev: React.FormEvent) => {
    ev.preventDefault(); const bad = whatIfError(n); if (bad) { setErr(bad); return; }
    setBusy(true); api.whatIf(Number(n)).then((x) => { setW(x); setErr(""); }).catch((e) => setErr(e instanceof ApiError ? e.message : "Could not reach the gateway.")).finally(() => setBusy(false));
  };
  return (
    <>
      <p className="muted">{hub.pool === "always" ? "Project chats on this site go to the hub's pool (DGW_HUB_POOL=always)." : hub.pool === "fallback" ? "Project chats go to the hub's pool when no node of this gateway can serve the model (DGW_HUB_POOL=fallback)." : "Project chats stay on this gateway's own nodes (DGW_HUB_POOL=off)."}</p>
      {p == null ? <p className="muted">This hub does not report project placement yet (it needs a hub version with the placement API).</p> : <div className="card">
        <strong>{p.projects} active project{p.projects === 1 ? "" : "s"} over {p.gateways_total} gateway{p.gateways_total === 1 ? "" : "s"}</strong>
        <span className="muted">pool power {fmt(p.power_total)} · share per project {fmt(p.share)} · {fmt(p.gateways_per_project)} gateways per project{p.sampled ? " · estimated from a sample" : ""}</span>
        <table className="table"><thead><tr><th>Gateway</th><th>Cluster</th><th>Slots</th><th>Reliability</th><th>Power</th><th>Projects</th></tr></thead>
          <tbody>{p.members.map((m) => <tr key={m.member_id}><td>{name(m.member_id)}{m.eligible ? "" : " (not eligible)"}</td><td>{m.cluster || "–"}</td><td>{m.slots}</td><td>{pct(m.reliability)}</td><td>{fmt(m.power)}</td><td>{fmt(m.projects)}</td></tr>)}</tbody></table>
      </div>}
      <form className="card" onSubmit={run}>
        <strong>What if</strong>
        <span className="muted">How this pool would split a number of projects. Advice only: the hub places projects itself and falls back to every eligible gateway.</span>
        <label>Number of projects<ChoiceInput choices={PROJECT_COUNTS} inputMode="numeric" value={n} onChange={(e) => setN(e.target.value)} /></label>
        <button type="submit" disabled={busy || !n.trim()}>Show</button>
        {err && <p role="alert" className="error">{err}</p>}
        {w && <>
          <span className="muted">{w.projects} projects · share per project {fmt(w.share)} · {fmt(w.gateways_per_project)} gateways per project</span>
          <table className="table"><thead><tr><th>Gateway</th><th>Power</th><th>Projects</th></tr></thead>
            <tbody>{w.members.map((m) => <tr key={m.member_id}><td>{name(m.member_id)}</td><td>{fmt(m.power)}</td><td>{m.projects}</td></tr>)}</tbody></table>
        </>}
      </form>
    </>
  );
}
