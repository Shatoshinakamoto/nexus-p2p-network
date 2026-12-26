// File: decentralized/web/src/pages/HubClusters.tsx
// Purpose: the Clusters card of the Federation Hub page (Admin tab): the federation hub's gateway clusters with their member
//   gateways, and, when this gateway holds the hub's admin key (DGW_HUB_ADMIN_KEY_FILE), creating, renaming and deleting a
//   cluster and moving a member gateway between clusters (federation-design.md section 9.2 item 4, slice 7h).
// Inputs: the hub view from GET /v1/admin/hub and the signed-in Api (admin key). Outputs: rendered text; four admin calls.
// Trust boundary: browser -> this gateway (operator gate, re-validation, audit) -> hub (admin key held server side only).
// Security controls:
//   - The browser never holds a hub key; every change goes through the gateway, which checks the admin key and admin network,
//     validates the change again and writes it to its audit log (CWE-602, NIST AC-3, AU-2).
//   - Names are checked here with the hub's own rule before sending, only to give a clear message; the server decides (CWE-20).
//   - Deleting asks for confirmation; the hub refuses to delete a cluster that still has members (409), and that text is shown.
//   - Labels and ids come from other operators' software and are rendered by React as text (CWE-79).
//   - Project pins (which cluster a project's pool requests prefer) are set by the web admin only, through the gateway; the
//     hub sees only the cluster name with the project's pseudonym, never the project's id or name.
import { useEffect, useState } from "react";
import { Api, ApiError, type HubInfo, type Project } from "../api";
import { CLUSTER_NAMES, ChoiceInput } from "../choices";

const msg = (e: unknown) => (e instanceof ApiError ? e.message : "Could not reach the gateway.");

/**
 * Checks the new-cluster form like the hub does. Pure, unit tested.
 * @param name 1-32 of a-z, 0-9 and -, not starting with -. @param label at most 64 characters.
 * @returns an error text, or "" when the form is fine.
 */
export function clusterFormError(name: string, label: string): string {
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(name)) return "Use 1 to 32 lowercase letters, digits or -, starting with a letter or digit.";
  if (label.length > 64) return "Keep the label to 64 characters.";
  return "";
}

/** Clusters card. onChanged reloads the hub view after a change (the gateway clears its 15 s cache on success). */
export function HubClusters({ api, hub, onChanged }: { api: Api; hub: HubInfo; onChanged: () => void }) {
  const [name, setName] = useState(""); const [label, setLabel] = useState(""); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const [edit, setEdit] = useState<{ name: string; label: string } | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const pinsShown = hub.configured && hub.ok && hub.clusters != null && hub.pool != null && hub.pool !== "off";
  useEffect(() => { if (pinsShown) api.projects().then(setProjects).catch(() => setProjects([])); }, [api, pinsShown]);
  if (!hub.configured || !hub.ok) return null;
  if (hub.clusters == null) return <p className="muted">This hub has no gateway clusters yet (it needs a hub version with the cluster API).</p>;
  const can = hub.can_edit_clusters === true;
  const members = hub.members ?? [];
  const run = (p: Promise<unknown>) => { setBusy(true); p.then(() => { setErr(""); onChanged(); }).catch((e) => setErr(msg(e))).finally(() => setBusy(false)); };
  const create = (ev: React.FormEvent) => {
    ev.preventDefault(); const bad = clusterFormError(name.trim(), label.trim()); if (bad) { setErr(bad); return; }
    run(api.createCluster(name.trim(), label.trim()).then(() => { setName(""); setLabel(""); }));
  };
  const remove = (n: string) => { if (window.confirm(`Delete the cluster "${n}"? Only an empty cluster can be deleted.`)) run(api.deleteCluster(n)); };
  const nameOf = (id: string) => { const m = members.find((x) => x.member_id === id); return m?.label || id.slice(0, 12) + "…"; };
  return (
    <>
      {err && <p role="alert" className="error">{err}</p>}
      {!can && <p className="muted">Read only. To change clusters here, give this gateway the hub's admin key in DGW_HUB_ADMIN_KEY_FILE, or use the hub's own admin page.</p>}
      <ul className="cards">
        {hub.clusters.map((c) => (
          <li key={c.name} className="card">
            <strong>{c.label || c.name}</strong> <span className="muted">{c.name}{c.open ? " · open joining lands here" : ""}</span>
            <span className="muted">{c.members.length ? c.members.map(nameOf).join(", ") : "no members"}</span>
            {can && (edit?.name === c.name
              ? <form className="row" onSubmit={(ev) => { ev.preventDefault(); if (edit.label.length > 64) { setErr("Keep the label to 64 characters."); return; } run(api.relabelCluster(c.name, edit.label.trim()).then(() => setEdit(null))); }}>
                  <label>Label<input value={edit.label} maxLength={64} onChange={(e) => setEdit({ name: c.name, label: e.target.value })} /></label>
                  <button type="submit" disabled={busy}>Save</button><button type="button" onClick={() => setEdit(null)}>Cancel</button></form>
              : <div className="row"><button onClick={() => setEdit({ name: c.name, label: c.label })}>Rename</button><button onClick={() => remove(c.name)} disabled={busy}>Delete</button></div>)}
          </li>
        ))}
      </ul>
      {can && <form className="card" onSubmit={create}>
        <strong>New cluster</strong>
        <label>Name (a-z, 0-9, -)<ChoiceInput choices={CLUSTER_NAMES.filter((c) => !hub.clusters!.some((x) => x.name === c.value))} value={name} maxLength={32} onChange={(e) => setName(e.target.value)} /></label>
        <label>Label (optional)<input value={label} maxLength={64} onChange={(e) => setLabel(e.target.value)} /></label>
        <button type="submit" disabled={busy || !name.trim()}>Create cluster</button>
      </form>}
      {pinsShown && projects.length > 0 && <div className="card">
        <strong>Project pins</strong>
        <span className="muted">A pinned project's chats prefer that cluster's gateways in the hub's pool; with no eligible gateway there, the hub uses its normal order.</span>
        {projects.map((p) => (
          <label key={p.id}>{p.name}
            <select value={p.cluster ?? ""} disabled={busy} onChange={(e) => {
              const v = e.target.value; setBusy(true);
              api.pinProject(p.id, v).then((r) => { setErr(""); setProjects((ps) => ps.map((x) => (x.id === p.id ? { ...x, cluster: r.cluster } : x))); }).catch((er) => setErr(msg(er))).finally(() => setBusy(false));
            }}>
              <option value="">No pin</option>
              {hub.clusters!.map((c) => <option key={c.name} value={c.name}>{c.label || c.name}</option>)}
            </select></label>
        ))}
      </div>}
      {can && members.length > 0 && <div className="card">
        <strong>Member gateways</strong>
        {members.filter((m) => m.status !== "revoked").map((m) => (
          <label key={m.member_id}>{m.label || m.member_id.slice(0, 12) + "…"}
            <select value={m.cluster ?? ""} disabled={busy} onChange={(e) => run(api.moveMember(m.member_id, e.target.value))}>
              <option value="">No cluster</option>
              {hub.clusters!.map((c) => <option key={c.name} value={c.name}>{c.label || c.name}</option>)}
            </select></label>
        ))}
      </div>}
    </>
  );
}
