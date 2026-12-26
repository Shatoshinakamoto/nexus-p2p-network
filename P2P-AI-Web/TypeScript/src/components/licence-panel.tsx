"use client";

/**
 * components/licence-panel.tsx -- checkbox-style licence acceptance producer (ADR-046/047, brainstorm page 12).
 *
 * Purpose: let an operator choose which model licences to accept and produce the flow-file `licence` block
 * the Go gateway enforces. PRODUCER only; the gateway is the ENFORCER (fail-closed, narrow-only,
 * NIST AC-3/AC-6/CM-7, CWE-863).
 *
 * Trust boundary: rendered in the browser. Output is a JSON block (copied or consumed by a caller). No
 * secret, command, or path is built from user text. Selectable ids come from the compiled-in registry
 * mirror (lib/licence.ts), never from free-form input (CWE-20).
 * Security:
 *   - CWE-863 / NIST AC-3: cannot grant access; the gateway re-validates server-side.
 *   - NIST CM-7: only known registry ids/flags/uses are selectable; unknown is an explicit opt-in.
 *   - CWE-922 / NIST SC-28 (local): the per-project store keeps ONLY the operator's selection
 *     (no secrets/tokens) in localStorage. Corrupt/missing data falls back to fail-closed defaults.
 *   - Project detection (LIC-8, lib/licence-detect.ts): picked LICENSE / package.json / Cargo.toml /
 *     pyproject.toml files are read in the browser only (never uploaded, 256 KiB cap); the suggestion
 *     is shown for review first, and unknown/conflicting projects suggest nothing (CWE-20).
 *   - No dependency added.
 */
import { useEffect, useMemo, useState } from "react";
import { buildLicenceBlock, formatLicenceBlock, LICENCE_FLAGS, LICENCE_USES, LICENCES, type LicenceBlock, type UnknownPolicy } from "@/lib/licence";
import { Button, Card } from "@/components/ui";
import { detectProjectLicence, readPickedFiles, type ProjectLicence } from "@/lib/licence-detect";
import { computeUsableShare, LICENCE_PRESET_DOORS, type CatalogModelLicence, type PresetDoor } from "@/lib/licence-presets";

type StoredProfile = { accepted: string[]; required: string[]; deny_use: string[]; unknown: UnknownPolicy; on_unresolved: UnknownPolicy };
const STORE_PREFIX = "p2p-ai.licence-profile.";
const DEFAULT_ACCEPTED = ["apache-2.0", "mit", "bsd-3-clause", "cc0-1.0", "cc-by-4.0"];
const DEFAULT_REQUIRED = ["commercial-allowed"];

function safeKey(name: string): string {
  // SECURITY (CWE-20/CWE-116): bound/normalise to a harmless localStorage key segment.
  const k = name.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "-").slice(0, 64);
  return k || "default";
}
function readProfile(key: string): StoredProfile | null {
  try {
    const raw = localStorage.getItem(STORE_PREFIX + key);
    if (!raw) return null;
    const v = JSON.parse(raw) as Partial<StoredProfile>;
    const knownIds = new Set(LICENCES.filter((l) => !l.sentinel).map((l) => l.id));
    const knownFlags = new Set(LICENCE_FLAGS as readonly string[]);
    const knownUses = new Set(LICENCE_USES as readonly string[]);
    const pick = (arr: unknown, known: Set<string>) =>
      Array.isArray(arr) ? Array.from(new Set(arr.filter((x): x is string => typeof x === "string" && known.has(x)))).slice(0, 32) : [];
    const pol = (x: unknown): UnknownPolicy => (x === "ask" || x === "stop" || x === "allow-this-request" ? x : "ask");
    return { accepted: pick(v.accepted, knownIds), required: pick(v.required, knownFlags), deny_use: pick(v.deny_use, knownUses), unknown: pol(v.unknown), on_unresolved: pol(v.on_unresolved) };
  } catch {
    // SECURITY (CWE-20): corrupt/unreadable storage is ignored (fail closed to defaults).
    return null;
  }
}
function writeProfile(key: string, p: StoredProfile): void {
  try { localStorage.setItem(STORE_PREFIX + key, JSON.stringify(p)); } catch { /* storage unavailable: panel still works */ }
}
function toggle(list: string[], v: string): string[] { return list.includes(v) ? list.filter((x) => x !== v) : [...list, v]; }

const UNKNOWN_OPTIONS: { value: UnknownPolicy; label: string }[] = [
  { value: "ask", label: "Ask / stop (recommended, fail closed)" },
  { value: "stop", label: "Stop (always refuse unresolved)" },
  { value: "allow-this-request", label: "Allow this request only (explicit narrow exception)" },
];

function CheckRow({ checked, onChange, label, hint }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint: string }) {
  return (
    <label className="flex cursor-pointer items-start gap-2 py-1 text-sm">
      <input type="checkbox" className="mt-0.5" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span><span className="text-slate-200">{label}</span> <span className="text-xs text-slate-500">— {hint}</span></span>
    </label>
  );
}

/**
 * @param profile       local store key (browser-only profile).
 * @param onBlockChange called with the produced block whenever it changes (a host form can save it).
 * @param initial       a server-stored block (a project's licence, LIC-9). When given, it seeds the panel instead
 *                      of the local store, and the local store is not written (the project row is the source).
 */
export function LicencePanel({ profile = "default", onBlockChange, initial }: { profile?: string; onBlockChange?: (block: LicenceBlock, json: string) => void; initial?: LicenceBlock | null }) {
  const [liveModels, setLiveModels] = useState<CatalogModelLicence[]>([]);
  useEffect(() => {
    let cancelled = false;
    fetch("/api/models")
      .then((r) => (r.ok ? r.json() : null))
      .then((d: { models?: CatalogModelLicence[] } | null) => {
        if (!cancelled && d && Array.isArray(d.models)) setLiveModels(d.models);
      })
      .catch(() => undefined);
    return () => { cancelled = true; };
  }, []);
  const [profileName, setProfileName] = useState(profile);
  const [accepted, setAccepted] = useState<string[]>(DEFAULT_ACCEPTED);
  const [required, setRequired] = useState<string[]>(DEFAULT_REQUIRED);
  const [denyUse, setDenyUse] = useState<string[]>([]);
  const [unknown, setUnknown] = useState<UnknownPolicy>("ask");
  const [onUnresolved, setOnUnresolved] = useState<UnknownPolicy>("ask");
  const [copied, setCopied] = useState(false);
  const [detected, setDetected] = useState<ProjectLicence | null>(null);

  async function detectFrom(files: FileList | null) {
    if (!files || files.length === 0) return;
    // SECURITY (CWE-400/CWE-20): bounded client-side read; only registry ids come out.
    setDetected(detectProjectLicence(await readPickedFiles(files)));
  }

  useEffect(() => {
    if (initial) {
      // The project's stored block wins over the browser store (LIC-9). Ids were validated server-side.
      setAccepted(initial.accepted ?? []);
      setRequired(initial.required ?? []);
      setDenyUse(initial.deny_use ?? []);
      setUnknown(initial.unknown);
      setOnUnresolved(initial.on_unresolved);
      return;
    }
    const p = readProfile(safeKey(profileName));
    setAccepted(p?.accepted ?? DEFAULT_ACCEPTED);
    setRequired(p?.required ?? DEFAULT_REQUIRED);
    setDenyUse(p?.deny_use ?? []);
    setUnknown(p?.unknown ?? "ask");
    setOnUnresolved(p?.on_unresolved ?? "ask");
    // eslint-disable-next-line react-hooks/exhaustive-deps -- seed once per profile; `initial` is read on mount only
  }, [profileName]);

  const block = useMemo(() => buildLicenceBlock({ required, accepted, unknown, denyUse, onUnresolved }), [required, accepted, unknown, denyUse, onUnresolved]);
  const json = useMemo(() => formatLicenceBlock(block), [block]);
  const usableShare = useMemo(
    () => (liveModels.length > 0 ? computeUsableShare(liveModels, block) : null),
    [liveModels, block],
  );
  function applyDoor(d: PresetDoor) {
    setAccepted([...(d.block.accepted ?? [])]);
    setRequired([...(d.block.required ?? [])]);
    setDenyUse([...(d.block.deny_use ?? [])]);
    setUnknown(d.block.unknown);
    setOnUnresolved(d.block.on_unresolved);
  }

  useEffect(() => { if (!initial) writeProfile(safeKey(profileName), { accepted, required, deny_use: denyUse, unknown, on_unresolved: onUnresolved }); }, [accepted, required, denyUse, unknown, onUnresolved, profileName, initial]);
  useEffect(() => { onBlockChange?.(block, json); }, [block, json, onBlockChange]);

  async function copy() {
    try { await navigator.clipboard.writeText(json); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { setCopied(false); }
  }

  const selectable = LICENCES.filter((l) => !l.sentinel);
  return (
    <Card title="Licence acceptance (produces the flow `licence` block)" right={<Button variant="ghost" onClick={() => void copy()}>{copied ? "Copied" : "Copy JSON"}</Button>}>
      <p className="mb-3 text-xs text-slate-400">Pick the model licences you accept by property. This produces the block only; the gateway enforces it fail-closed (a model with an unknown or disallowed licence is refused before routing). Unknown is never treated as permissive.</p>
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <label className="text-xs text-slate-400"><span className="mb-1 block font-semibold">Profile / project name (stored locally)</span>
          <input className="w-56 rounded-lg border border-white/10 bg-black/30 px-3 py-2 font-mono text-sm" value={profileName} onChange={(e) => setProfileName(e.target.value)} maxLength={64} aria-label="Licence profile name" placeholder="default" />
        </label>
        <p className="m-0 text-xs text-slate-500">Saved locally for this profile (choices only; no secrets). The gateway validates and enforces the block; this panel never grants access.</p>
      </div>
      <div className="mb-3 rounded border border-white/10 p-2 text-xs text-slate-400">
        <p className="m-0 mb-1.5 font-semibold text-slate-200">Quick presets (ChooseALicense-style)</p>
        <div className="flex flex-wrap gap-1.5">
          {LICENCE_PRESET_DOORS.map((d) => (
            <Button key={d.id} type="button" variant="ghost" title={d.summary} onClick={() => applyDoor(d)}>
              {d.title}
            </Button>
          ))}
        </div>
        {usableShare && (
          <p className="m-0 mt-2 text-slate-200" aria-live="polite">
            Usable now: <strong>{usableShare.pct}%</strong> ({usableShare.usable} of {usableShare.total} listed models)
          </p>
        )}
      </div>
      <div className="mb-3 rounded border border-white/10 p-2 text-xs text-slate-400">
        <label className="block"><span className="mb-1 block font-semibold">Detect from your project (LICENSE, package.json, Cargo.toml, pyproject.toml)</span>
          <input type="file" multiple aria-label="Pick project licence files" onChange={(e) => void detectFrom(e.target.files)} />
        </label>
        {detected && (
          <div className="mt-2">
            <p className="m-0">Project licence: <strong className="text-slate-200">{detected.id}</strong>{detected.conflict ? " (files disagree, nothing suggested; choose below)" : ""}{detected.id === "unknown" && !detected.conflict ? " (not recognised, nothing suggested; choose below)" : ""}</p>
            {detected.evidence.map((e) => <p key={e} className="m-0 font-mono">{e}</p>)}
            {detected.suggested.length > 0 && (
              <div className="mt-1 flex items-center gap-2"><span>Suggested: {detected.suggested.join(", ")}</span><Button variant="ghost" onClick={() => setAccepted(detected.suggested)}>Use suggestion</Button></div>
            )}
          </div>
        )}
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <p className="mb-1 text-xs font-semibold text-slate-400">Accepted licences (model licence must be one of these)</p>
          <div className="max-h-72 overflow-y-auto rounded border border-white/10 p-2">
            {selectable.map((l) => <CheckRow key={l.id} checked={accepted.includes(l.id)} onChange={() => setAccepted((v) => toggle(v, l.id))} label={`${l.id} (${l.spdx})`} hint={l.plain} />)}
          </div>
          <p className="mt-2 text-xs text-slate-500">No selection means no accepted-id filter (required properties still apply). Unknown licences are still refused unless you allow them explicitly below.</p>
        </div>
        <div className="space-y-3">
          <div>
            <p className="mb-1 text-xs font-semibold text-slate-400">Required properties</p>
            <div className="rounded border border-white/10 p-2">
              {LICENCE_FLAGS.filter((f) => f !== "unknown" && f !== "non-commercial").map((f) => <CheckRow key={f} checked={required.includes(f)} onChange={() => setRequired((v) => toggle(v, f))} label={f} hint={f === "commercial-allowed" ? "allow commercial use" : f === "permissive" ? "permissive terms" : f === "attribution" ? "attribution required acceptable" : f === "copyleft" ? "copyleft acceptable" : f === "share-alike" ? "share-alike acceptable" : f === "use-restrictions" ? "use-restrictions (e.g. RAIL) acceptable" : f === "rail" ? "Responsible-AI terms acceptable" : f} />)}
            </div>
          </div>
          <div>
            <p className="mb-1 text-xs font-semibold text-slate-400">Deny these uses</p>
            <div className="rounded border border-white/10 p-2">
              {LICENCE_USES.map((u) => <CheckRow key={u} checked={denyUse.includes(u)} onChange={() => setDenyUse((v) => toggle(v, u))} label={u} hint={u === "train" ? "do not route to models not usable for training" : u === "redistribute" ? "do not route where redistribution is blocked" : "do not route where copying outputs is blocked"} />)}
            </div>
          </div>
          <div>
            <p className="mb-1 text-xs font-semibold text-slate-400">When a model&apos;s licence is unknown</p>
            <select className="w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 text-sm" value={unknown} onChange={(e) => setUnknown(e.target.value as UnknownPolicy)}>
              {UNKNOWN_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </div>
          <div>
            <p className="mb-1 text-xs font-semibold text-slate-400">When resolution is unresolved (no evidence)</p>
            <select className="w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 text-sm" value={onUnresolved} onChange={(e) => setOnUnresolved(e.target.value as UnknownPolicy)}>
              {UNKNOWN_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
          </div>
        </div>
      </div>
      <div className="mt-3">
        <p className="mb-1 text-xs font-semibold text-slate-400">Produced `licence` block (flow file / routing_profile.licence)</p>
        <pre className="max-h-56 overflow-auto rounded border border-white/10 bg-black/30 p-3 font-mono text-xs" aria-label="Licence block JSON">{json}</pre>
        <p className="mt-1 text-xs text-slate-500">Paste this as the <code className="font-mono">licence</code> key in a flow file or as <code className="font-mono">routing_profile.licence</code>. The gateway validates it against the 17-licence registry and enforces it fail-closed (narrow-only). A request may narrow this further but never widen it.</p>
      </div>
    </Card>
  );
}
