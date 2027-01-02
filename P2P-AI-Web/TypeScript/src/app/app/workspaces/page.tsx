"use client";
// Workspaces: ask a provider of the network for a container, a Compose project or a small virtual machine, work in it,
// keep its files and look at a web service that runs inside (docs/features/peer-spaces.md).
//
// Trust boundary: file names, command output, logs and previews come from the workspace and are untrusted. React shows
// them as text (no dangerouslySetInnerHTML, CWE-79); a preview opens on its own origin in a new tab without a link back
// to this page (CWE-1022). Requests go through the allow-listed /api/workspaces proxy with the user's own gateway key;
// the gateway and the provider enforce every limit.
import { useCallback, useEffect, useState } from "react";
import { api, fmtBytes, useApi } from "@/lib/client";
import { Badge, Button, Card, ErrorText } from "@/components/ui";
import { SpaceStart, type Offer, type Snapshot } from "@/components/space-start";
import { SpaceDetail, type Space } from "@/components/space-detail";

const W = "/api/workspaces";
const when = (s: number) => (s > 0 ? new Date(s * 1000).toLocaleString() : "");

export default function WorkspacesPage() {
  const offers = useApi<{ data: Offer[] }>(`${W}/offers`);
  const list = useApi<{ data: Space[]; snapshots: Snapshot[] }>(`${W}/spaces`);
  const [open, setOpen] = useState("");
  const [error, setError] = useState("");
  const spaces = list.data?.data ?? [];
  const snaps = list.data?.snapshots ?? [];
  const reload = list.reload;

  // Poll quickly only while something is starting, so an idle page is quiet.
  const starting = spaces.some((s) => s.state === "starting");
  useEffect(() => {
    const t = setInterval(() => void reload(), starting ? 2000 : 15000);
    return () => clearInterval(t);
  }, [reload, starting]);

  const start = useCallback(async (body: Record<string, unknown>) => {
    setError("");
    try {
      const s = await api<Space>(`${W}/spaces`, { method: "POST", body });
      setOpen(s.id);
      await reload();
    } catch (e) { setError(e instanceof Error ? e.message : "Failed"); }
  }, [reload]);

  async function dropSnapshot(s: Snapshot) {
    if (!window.confirm(`Delete the snapshot "${s.title || s.source}"? Its files are gone afterwards.`)) return;
    setError("");
    try { await api(`${W}/snapshots/${s.id}`, { method: "DELETE" }); await reload(); } catch (e) { setError(e instanceof Error ? e.message : "Failed"); }
  }

  const current = spaces.find((s) => s.id === open);
  return (
    <div className="mx-auto max-w-6xl space-y-4 p-4">
      <h1 className="text-xl font-semibold">Workspaces</h1>
      <p className="text-sm text-slate-400">
        A workspace is a closed container or virtual machine on a provider&apos;s computer. It has no internet access and cannot reach the
        provider&apos;s own files or network. The provider can technically read what you put in it, so keep passwords and private keys out.
      </p>
      <ErrorText>{error || offers.error || list.error}</ErrorText>

      <Card title="Your workspaces">
        {spaces.length === 0 && <p className="text-sm text-slate-400">None yet. Start one below.</p>}
        <ul className="space-y-1" data-testid="spaces">
          {spaces.map((s) => (
            <li key={s.id}>
              <button type="button" aria-expanded={open === s.id} onClick={() => setOpen(open === s.id ? "" : s.id)} className={`flex w-full flex-wrap items-center gap-2 rounded-lg px-2 py-2 text-left text-sm hover:bg-white/5 ${open === s.id ? "bg-white/5" : ""}`}>
                <span className="font-medium">{s.title || s.source || s.kind}</span>
                <Badge tone={s.state === "open" ? (s.activity === "paused" ? "amber" : "green") : s.state === "starting" ? "indigo" : "red"}>{s.state === "open" ? s.activity ?? "running" : s.state}</Badge>
                <Badge>{s.kind === "vm" ? "virtual machine" : s.kind}</Badge>
                <span className="text-xs text-slate-400">on {s.provider}{s.expires_at ? `, until ${when(s.expires_at)}` : ""}</span>
              </button>
              {s.error && <p className="px-2 text-xs text-red-300">{s.error.message}</p>}
            </li>
          ))}
        </ul>
      </Card>

      {current && <SpaceDetail key={current.id} space={current} onChanged={() => void reload()} onClosed={() => { setOpen(""); void reload(); }} />}

      <SpaceStart offers={offers.data?.data ?? null} snapshots={snaps} spaces={spaces} onStart={start} />

      {snaps.length > 0 && (
        <Card title="Snapshots">
          <ul className="space-y-1 text-sm">
            {snaps.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center justify-between gap-2">
                <span>{s.title || s.source} <span className="text-xs text-slate-400">{fmtBytes(s.size_bytes)} on {s.provider}, kept until {when(s.expires_at)}</span></span>
                <Button variant="ghost" onClick={() => void dropSnapshot(s)}>Delete</Button>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}
