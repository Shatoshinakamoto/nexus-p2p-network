"use client";
// Start form of the Workspaces page: what to run (an image, a Compose project, a virtual machine or a snapshot), the
// walls around it, and its size and time.
// Security: the form offers only what a provider offers; the gateway and the provider's broker check every value again.
// The Compose text is sent as text and read by the gateway's own strict parser (compose rules: no host folders, no
// privileged services). Dependencies: the shared UI kit.
import { useState } from "react";
import { fmt } from "@/lib/client";
import { Badge, Button, Card, Field, Input } from "@/components/ui";

export type Offer = { provider: string; trust: string; kinds: string[]; isolations: string[]; max: number; free: number; memory_mb: number; disk_mb: number; cpus: number; max_ttl_s: number; max_idle_s: number; snapshots: number; preview: boolean; data: string[]; packages?: boolean };
export type Snapshot = { id: string; kind: string; title: string; provider: string; source: string; expires_at: number; size_bytes: number };
type Joinable = { id: string; title: string; source: string; state: string; kind: string; network?: string };

// Common toolchains to start from; any public registry image works.
const IMAGES = ["node:22-alpine", "python:3.13-slim", "golang:1.25-alpine", "rust:1-slim", "eclipse-temurin:21", "php:8.4-cli", "ruby:3.4-slim", "gcc:15", "debian:stable-slim"];
const select = "w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 text-sm";
const KIND = { container: "One container", compose: "Compose project", vm: "Virtual machine" } as const;
const WALL: Record<string, string> = { "": "The provider's default", container: "Container", gvisor: "Container with its own kernel in front (gVisor)", vm: "Virtual machine around the container" };
const HOURS = [1, 4, 12, 24, 72, 168];

/**
 * @param offers providers that serve this user, null while loading; @param onStart gets the body of POST /v1/spaces.
 */
export function SpaceStart({ offers, snapshots, spaces, onStart }: { offers: Offer[] | null; snapshots: Snapshot[]; spaces: Joinable[]; onStart: (body: Record<string, unknown>) => Promise<void> }) {
  const [kind, setKind] = useState<keyof typeof KIND>("container");
  const [title, setTitle] = useState("");
  const [image, setImage] = useState(IMAGES[0]);
  const [snapshot, setSnapshot] = useState("");
  const [compose, setCompose] = useState("");
  const [main, setMain] = useState("");
  const [isolation, setIsolation] = useState("");
  const [provider, setProvider] = useState("");
  const [hours, setHours] = useState(4);
  const [memory, setMemory] = useState("");
  const [disk, setDisk] = useState("");
  const [preview, setPreview] = useState(true);
  const [join, setJoin] = useState("");
  const [packages, setPackages] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  if (offers === null) return null;
  const fits = offers.filter((o) => o.kinds.includes(kind) && (!provider || o.provider === provider));
  const kinds = (Object.keys(KIND) as (keyof typeof KIND)[]).filter((k) => offers.some((o) => o.kinds.includes(k)));
  const walls = [...new Set(fits.flatMap((o) => o.isolations))].filter((w) => w in WALL);
  const maxHours = Math.max(0, ...fits.map((o) => o.max_ttl_s)) / 3600;
  const canPreview = kind !== "vm" && fits.some((o) => o.preview);
  const canPackage = kind === "container" && !join && fits.some((o) => o.packages);
  const mySnaps = snapshots.filter((s) => s.kind === kind);

  async function submit() {
    setBusy(true);
    const b: Record<string, unknown> = { kind, ttl_s: Math.round(Math.min(hours, maxHours) * 3600) };
    if (title.trim()) b.title = title.trim();
    if (provider) b.provider = provider;
    if (isolation) b.isolation = isolation;
    if (memory) b.memory_mb = Number(memory);
    if (disk) b.disk_mb = Number(disk);
    if (kind === "compose") { b.compose = compose; b.main = main.trim(); }
    else if (snapshot) b.snapshot = snapshot;
    else if (kind === "container") b.image = image.trim();
    if (kind === "container") {
      if (preview && canPreview) b.private = true;
      if (join) b.join = join;
      if (packages && canPackage) b.packages = true;
      if (name.trim()) b.name = name.trim();
    }
    try { await onStart(b); } finally { setBusy(false); }
  }

  return (
    <Card title="Start a workspace" right={<Badge tone={fits.some((o) => o.free > 0) ? "green" : "amber"}>{fits.reduce((n, o) => n + o.free, 0)} places free</Badge>}>
      {offers.length === 0
        ? <p className="text-sm text-slate-400">No provider offers workspaces to you right now. A provider switches them on with <code>setup.sh --spaces</code>.</p>
        : (
          <form className="space-y-3" data-testid="space-start" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
            <div role="radiogroup" aria-label="Kind" className="flex flex-wrap gap-2">
              {kinds.map((k) => <Button key={k} type="button" role="radio" aria-checked={kind === k} variant={kind === k ? "primary" : "ghost"} onClick={() => { setKind(k); setSnapshot(""); setIsolation(""); }}>{KIND[k]}</Button>)}
            </div>
            <p className="text-xs text-slate-400">
              {kind === "container" && "Any language: pick a toolchain image, then upload your project."}
              {kind === "compose" && "Several services from one Compose file. The files of the project are shared with the main service."}
              {kind === "vm" && "Runs commands under a Linux kernel of your own, for kernel patches, modules and drivers. Build the kernel in the workspace, then boot it."}
            </p>
            {mySnaps.length > 0 && kind !== "compose" && (
              <Field label="Start from"><select value={snapshot} onChange={(e) => setSnapshot(e.target.value)} className={select}><option value="">{kind === "vm" ? "An empty workspace" : "An image"}</option>{mySnaps.map((s) => <option key={s.id} value={s.id}>Snapshot: {s.title || s.source}</option>)}</select></Field>
            )}
            {kind === "container" && !snapshot && (
              <Field label="Image" hint="From a public registry. It needs /bin/sh."><Input list="space-images" value={image} onChange={(e) => setImage(e.target.value)} maxLength={255} required /><datalist id="space-images">{IMAGES.map((i) => <option key={i} value={i} />)}</datalist></Field>
            )}
            {kind === "compose" && (
              <>
                <Field label="Compose file"><textarea value={compose} onChange={(e) => setCompose(e.target.value)} rows={8} required spellCheck={false} className={`${select} font-mono`} placeholder={"services:\n  web:\n    image: node:22-alpine\n  db:\n    image: postgres:17-alpine"} /></Field>
                <Field label="Main service" hint="Your commands run in this one."><Input value={main} onChange={(e) => setMain(e.target.value)} maxLength={63} required /></Field>
              </>
            )}
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Name"><Input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={80} placeholder="My project" /></Field>
              <Field label="Keep it for"><select value={hours} onChange={(e) => setHours(Number(e.target.value))} className={select}>{HOURS.filter((h, i) => i === 0 || h <= maxHours).map((h) => <option key={h} value={h}>{h === 1 ? "1 hour" : h < 24 ? `${h} hours` : h === 24 ? "1 day" : `${h / 24} days`}</option>)}</select></Field>
              <Field label="Walls"><select value={isolation} onChange={(e) => setIsolation(e.target.value)} className={select}><option value="">{WALL[""]}</option>{walls.map((w) => <option key={w} value={w}>{WALL[w]}</option>)}</select></Field>
            </div>
            {canPreview && kind === "container" && (
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={preview} onChange={(e) => setPreview(e.target.checked)} /> I want to open a web page that runs in it</label>
            )}
            {canPackage && (
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={packages} onChange={(e) => setPackages(e.target.checked)} /> Let it install packages (only from the usual package registries)</label>
            )}
            <details className="text-sm">
              <summary className="cursor-pointer text-slate-300">More choices</summary>
              <div className="mt-2 grid gap-3 sm:grid-cols-3">
                <Field label="Provider"><select value={provider} onChange={(e) => setProvider(e.target.value)} className={select}><option value="">The one with the most room</option>{offers.map((o) => <option key={o.provider} value={o.provider}>{o.provider} ({o.trust})</option>)}</select></Field>
                <Field label="Memory (MB)" hint={`At most ${fmt(Math.max(0, ...fits.map((o) => o.memory_mb)))}`}><Input type="number" min={64} value={memory} onChange={(e) => setMemory(e.target.value)} /></Field>
                <Field label="Storage (MB)" hint={`At most ${fmt(Math.max(0, ...fits.map((o) => o.disk_mb)))}`}><Input type="number" min={64} value={disk} onChange={(e) => setDisk(e.target.value)} /></Field>
                {kind === "container" && <Field label="Join a workspace" hint="Both can then talk to each other by name."><select value={join} onChange={(e) => setJoin(e.target.value)} className={select}><option value="">None</option>{spaces.filter((s) => s.state === "open" && s.network === "private").map((s) => <option key={s.id} value={s.id}>{s.title || s.source}</option>)}</select></Field>}
                {kind === "container" && <Field label="Name for the others"><Input value={name} onChange={(e) => setName(e.target.value)} pattern="[a-z0-9][a-z0-9\-]{0,30}" placeholder="web" /></Field>}
              </div>
            </details>
            <Button type="submit" disabled={busy || fits.length === 0}>{busy ? "Asking a provider" : "Start"}</Button>
          </form>
        )}
    </Card>
  );
}
