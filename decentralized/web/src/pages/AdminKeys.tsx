// File: decentralized/web/src/pages/AdminKeys.tsx
// Purpose: the admin parts that P2P-Web has on its Keys, Usage and Users pages, rebuilt on the gateway's own key store: list,
//   create and revoke API keys (with an optional monthly token cap), this month's usage per key, and the audit log of admin
//   changes and refused admin requests. Rendered at the end of the Admin tab (admin keys only).
// Inputs: the signed-in Api (admin key; the server checks the role on every call, CWE-602). Outputs: rendered text.
// Security controls:
//   - A new key's secret is shown once, in component state only, never written to browser storage (CWE-922, CWE-312), and is
//     cleared when the card is closed or the page reloads.
//   - Revoking asks for confirmation (the click names the key) so one mis-tap does not cut someone off.
//   - Names and paths from the server are rendered as text by React (CWE-79); the key id is shown, the secret never again.
//   - The root admin key ("admin-root") cannot be revoked from here: the server keeps it outside the key store.
import { useEffect, useState } from "react";
import { Api, ApiError, type AuditEvent, type KeyInfo, type Usage } from "../api";
import { ChoiceInput, TOKEN_CAPS } from "../choices";

const msg = (e: unknown) => (e instanceof ApiError ? e.message : "Could not reach the gateway.");
const n = (x: number) => x.toLocaleString("en-US");

/**
 * Validates the create-key form. Returns an error text or "" when it is fine.
 * name: 1-64 characters; cap: empty (no cap) or a whole number of tokens from 0 to 10^12. Pure, unit tested.
 */
export function keyFormError(name: string, cap: string): string {
  if (!name.trim() || name.trim().length > 64) return "Give the key a name of 1 to 64 characters.";
  if (cap.trim() && (!/^\d{1,13}$/.test(cap.trim()) || Number(cap) > 1e12)) return "The monthly cap must be a whole number of tokens, or empty for no cap.";
  return "";
}

export function AdminKeys({ api }: { api: Api }) {
  const [keys, setKeys] = useState<KeyInfo[]>([]); const [usage, setUsage] = useState<Usage[]>([]); const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [name, setName] = useState(""); const [role, setRole] = useState<"user" | "admin">("user"); const [cap, setCap] = useState("");
  const [secret, setSecret] = useState<{ id: string; key: string } | null>(null); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const load = () => {
    api.keys().then(setKeys).catch((e) => setErr(msg(e)));
    api.allUsage().then(setUsage).catch(() => setUsage([]));
    api.audit().then(setAudit).catch(() => setAudit([]));
  };
  useEffect(load, [api]); // eslint-disable-line react-hooks/exhaustive-deps

  const create = (ev: React.FormEvent) => {
    ev.preventDefault(); const bad = keyFormError(name, cap); if (bad) { setErr(bad); return; }
    setBusy(true);
    api.createKey(name.trim(), role, cap.trim() ? Number(cap) : undefined)
      .then((k) => { setSecret({ id: k.id, key: k.key }); setName(""); setCap(""); setErr(""); load(); })
      .catch((e) => setErr(msg(e))).finally(() => setBusy(false));
  };
  const revoke = (k: KeyInfo) => {
    if (!window.confirm(`Revoke the key "${k.name}"? Apps using it stop working at once.`)) return;
    api.deleteKey(k.id).then(() => { setErr(""); load(); }).catch((e) => setErr(msg(e)));
  };
  const used = new Map(usage.map((u) => [u.key_id, u]));
  return (
    <>
      <h3>API keys</h3>
      {err && <p role="alert" className="error">{err}</p>}
      {secret && <div className="card" role="status">
        <strong>New key: copy it now, it is shown only once</strong>
        <code className="wrap">{secret.key}</code>
        <div className="row"><button onClick={() => navigator.clipboard?.writeText(secret.key).catch(() => {})}>Copy</button><button onClick={() => setSecret(null)}>Done</button></div>
      </div>}
      <form className="card" onSubmit={create}>
        <label>Name<input value={name} maxLength={64} onChange={(e) => setName(e.target.value)} placeholder="for example: alice-laptop" /></label>
        <label>Role<select value={role} onChange={(e) => setRole(e.target.value as "user" | "admin")}><option value="user">user</option><option value="admin">admin</option></select></label>
        <label>Monthly token cap (empty = none)<ChoiceInput choices={TOKEN_CAPS} inputMode="numeric" value={cap} onChange={(e) => setCap(e.target.value)} /></label>
        <button className="primary" type="submit" disabled={busy}>{busy ? "Creating…" : "Create key"}</button>
      </form>
      <ul className="cards">{keys.map((k) => { const u = used.get(k.id); return (
        <li key={k.id} className="card"><strong>{k.name}</strong>
          <span className="muted">{k.role} · id {k.id} · {k.monthly_cap == null ? "no cap" : `cap ${n(k.monthly_cap)}`}{k.min_trust ? ` · nodes ${k.min_trust}+` : ""}{k.models ? ` · models ${k.models.join(", ")}` : ""}</span>
          <span className="muted">{u ? `${n(u.total_tokens)} tokens, ${n(u.requests)} requests this month` : "no use this month"}</span>
          {k.id !== "admin-root" && <button onClick={() => revoke(k)}>Revoke</button>}
        </li>); })}</ul>
      <h3>Audit log</h3>
      {audit.length === 0 ? <p className="muted">No admin changes or refused admin requests recorded since start.</p> :
        <table className="table"><thead><tr><th>When</th><th>What</th><th>Key</th><th>Result</th></tr></thead><tbody>
          {audit.slice(0, 50).map((a, i) => <tr key={i}><td>{new Date(a.at * 1000).toLocaleString()}</td><td>{a.method} {a.path}</td><td>{a.key_id || "-"}</td><td className={a.kind === "denied" ? "bad" : ""}>{a.kind === "denied" ? `refused (${a.status})` : a.status}</td></tr>)}
        </tbody></table>}
    </>
  );
}
