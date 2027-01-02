/**
 * hosting.ts -- the pure logic of the "Storage and sites" page (no DOM, no React), run under `node --test`.
 *
 * Purpose: turn the saved limits (bytes) into what a person types (GiB, MiB per second, one line per time) and back, with one
 * plain sentence when something is missing; and put the answers of `p2phost` into words.
 * Trust boundary: what the person typed, and JSON from our own program. Rust and p2phost check every value again; the checks
 * here only give a better message earlier (CWE-20, CWE-602).
 * Security: nothing here builds HTML; the page renders every value as React text (CWE-79).
 */
import type { HostingDone, HostingLimits, Lend, LendKind } from "./ipc.ts";

const GiB = 2 ** 30;
const MiB = 2 ** 20;

/** The limits as the form holds them: text, so that a half-typed number is not changed under the person's hands. */
export interface LimitsDraft {
  folders: { path: string; gib: string }[];
  keepFreeGib: string;
  /** "" or "0" = no limit. */
  perDayGib: string;
  perSecondMib: string;
  /** One time per line. */
  hours: string;
  owners: { key: string; gib: string }[];
  /** One relay per line. */
  relays: string;
  holePunching: boolean;
  showSites: boolean;
}

/** A size as short text without rounding it to another value: 20, 0.5, 1.25. */
const short = (bytes: number, unit: number): string => String(Number((bytes / unit).toFixed(3)));

export function toDraft(l: HostingLimits): LimitsDraft {
  return {
    folders: l.folders.map((f) => ({ path: f.path, gib: short(f.max_bytes, GiB) })),
    keepFreeGib: short(l.keep_free_bytes, GiB), perDayGib: short(l.upload_per_day_bytes, GiB),
    perSecondMib: short(l.upload_bytes_per_second, MiB), hours: l.hours.join("\n"),
    owners: l.owners.map((o) => ({ key: o.key, gib: short(o.max_bytes, GiB) })), relays: l.relays.join("\n"),
    holePunching: l.hole_punching, showSites: l.show_sites,
  };
}

/** Reads a size: digits with an optional point or comma. Returns bytes, or null when it is not a size. */
export function size(text: string, unit: number): number | null {
  const t = text.trim().replace(",", ".");
  if (!/^\d{1,9}(\.\d{1,6})?$/.test(t)) return null;
  const n = Math.round(Number(t) * unit);
  return Number.isSafeInteger(n) ? n : null;
}

const lines = (t: string): string[] => t.split("\n").map((s) => s.trim()).filter((s) => s !== "");

/** What to say about the first line that is not a time, or "". */
function wrongHours(hours: string[]): string {
  const wrong = hours.find((h) => !/^(daily|(sun|mon|tue|wed|thu|fri|sat)([-,](sun|mon|tue|wed|thu|fri|sat))*) \d\d:\d\d-\d\d:\d\d$/.test(h));
  return wrong === undefined ? "" : `"${wrong}" is not a time. Write it like: mon-fri 18:00-08:00`;
}

/** The limits to save, or what to correct first. */
export function fromDraft(d: LimitsDraft): { ok: true; limits: HostingLimits } | { ok: false; error: string } {
  const no = (error: string) => ({ ok: false as const, error });
  if (d.folders.length === 0) return no("Choose at least one folder to lend.");
  const folders: HostingLimits["folders"] = [];
  for (const f of d.folders) {
    const n = size(f.gib, GiB);
    if (n === null || n < MiB) return no(`Enter how many GiB of ${f.path} may be used.`);
    folders.push({ path: f.path, max_bytes: n });
  }
  const owners: HostingLimits["owners"] = [];
  for (const o of d.owners) {
    const key = o.key.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(key)) return no("A person's key has 64 characters: digits and the letters a to f. Ask them to copy it again.");
    if (owners.some((x) => x.key === key)) return no("The same person is listed twice.");
    const n = size(o.gib, GiB);
    if (n === null || n < MiB) return no("Enter how many GiB each person may use.");
    owners.push({ key, max_bytes: n });
  }
  const keep = size(d.keepFreeGib, GiB);
  const day = size(d.perDayGib || "0", GiB);
  const second = size(d.perSecondMib || "0", MiB);
  if (keep === null) return no("Enter how many GiB must always stay free.");
  if (day === null) return no("Enter the upload per day in GiB, or 0 for no limit.");
  if (second === null || (second > 0 && second < 16384)) return no("Enter the speed in MiB per second (at least 0.016), or 0 for no limit.");
  const hours = lines(d.hours);
  const wrong = wrongHours(hours);
  if (wrong) return no(wrong);
  return {
    ok: true,
    limits: { folders, keep_free_bytes: keep, upload_per_day_bytes: day, upload_bytes_per_second: second, hours, owners,
      relays: lines(d.relays), hole_punching: d.holePunching, show_sites: d.showSites },
  };
}

/** The kinds of lending in plain words, in the order the page shows them. */
export const LEND_KINDS: { id: LendKind; label: string; hint: string }[] = [
  { id: "storage", label: "Keep other people's files", hint: "Encrypted. You cannot read them." },
  { id: "sites", label: "Show other people's sites", hint: "Visitors load them from this computer." },
  { id: "compute", label: "Run AI models and benchmark work", hint: "Uses the processor and the graphics card." },
  { id: "sandbox", label: "Run other people's code, and let others steer apps", hint: "Closed off from your files." },
  { id: "web", label: "Read websites for others", hint: "The websites see your internet address." },
];

/** The limits of the whole computer as the form holds them. "" and "0" mean no limit. */
export interface LendDraft {
  off: string[]; hours: string; keepFreeGib: string; storageGib: string; perDayGib: string; perSecondMib: string;
  jobs: string; cpu: string; ram: string; gpu: string; own: string;
}

export function toLendDraft(l: Lend): LendDraft {
  return {
    off: l.off, hours: l.hours.join("\n"), keepFreeGib: short(l.keep_free_bytes, GiB), storageGib: short(l.storage_max_bytes, GiB),
    perDayGib: short(l.upload_per_day_bytes, GiB), perSecondMib: short(l.upload_bytes_per_second, MiB), jobs: String(l.max_jobs),
    cpu: String(l.max_cpu_percent), ram: String(l.max_ram_percent), gpu: String(l.max_gpu_percent), own: l.own_gateways.join("\n"),
  };
}

/** The limits to save, or what to correct first. `was` gives what the form does not hold: the pause. */
export function fromLendDraft(d: LendDraft, was: Lend): { ok: true; limits: Lend } | { ok: false; error: string } {
  const no = (error: string) => ({ ok: false as const, error });
  const free = size(d.keepFreeGib || "0", GiB), store = size(d.storageGib || "0", GiB), day = size(d.perDayGib || "0", GiB);
  const second = size(d.perSecondMib || "0", MiB), jobs = size(d.jobs || "0", 1);
  if (free === null) return no("Enter how many GiB must always stay free, or 0.");
  if (store === null) return no("Enter how many GiB others may fill, or 0 for no limit.");
  if (day === null) return no("Enter the upload per day in GiB, or 0 for no limit.");
  if (second === null || (second > 0 && second < 16384)) return no("Enter the speed in MiB per second (at least 0.016), or 0 for no limit.");
  if (jobs === null || jobs > 1000) return no("Enter how many jobs may run at once, or 0 for no limit.");
  const pct: number[] = [];
  for (const [t, name] of [[d.cpu, "processor"], [d.ram, "memory"], [d.gpu, "graphics card"]] as const) {
    const n = (t || "0").trim();
    if (!/^\d{1,3}$/.test(n) || Number(n) > 100) return no(`Enter a whole number from 0 to 100 for the ${name}.`);
    pct.push(Number(n));
  }
  const hours = lines(d.hours);
  const wrong = wrongHours(hours);
  if (wrong) return no(wrong);
  return {
    ok: true,
    limits: { ...was, off: d.off, hours, keep_free_bytes: free, storage_max_bytes: store, upload_per_day_bytes: day,
      upload_bytes_per_second: second, max_jobs: jobs, max_cpu_percent: pct[0]!, max_ram_percent: pct[1]!, max_gpu_percent: pct[2]!,
      own_gateways: lines(d.own) },
  };
}

/** One line on what this computer gives now. */
export function lendingText(refused: Record<string, string>): string {
  const why = Object.values(refused);
  if (why.length > 0 && why.every((w) => w === "paused")) return "Everything is paused.";
  if (why.length > 0 && why.every((w) => w !== "")) return "Nothing is lent now: your hours or switches say no.";
  const n = why.filter((w) => w !== "").length;
  return n === 0 ? "All kinds of lending are allowed now." : `${n} of ${why.length} kinds of lending are off now.`;
}

/** The site name for a folder: its last part in small letters, with hyphens for everything else. */
export function siteName(folder: string): string {
  const last = folder.split(/[\\/]/).filter((s) => s !== "").pop() ?? "";
  return last.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "").slice(0, 63).replace(/-+$/, "");
}

/** A file the scan stopped before publishing. */
export interface Finding { file: string; line: number; kind: string }

/** The findings of a stopped publish; an empty list when it was stopped by something else. */
export function findings(d: HostingDone): Finding[] {
  const s = (d.data as { stopped?: unknown } | null)?.stopped;
  if (d.ok || !Array.isArray(s)) return [];
  return s.filter((f): f is Finding => typeof f?.file === "string" && typeof f?.kind === "string");
}

/** One provider's line after a push or a check. */
export interface Report { provider: string; ok: boolean; sent?: number; asked?: number; good?: number; error?: string }

export function reports(d: HostingDone): Report[] {
  return Array.isArray(d.data) ? d.data.filter((r): r is Report => typeof r?.provider === "string" && typeof r?.ok === "boolean") : [];
}

export function reportText(r: Report): string {
  if (!r.ok) return r.error || "it failed";
  if (r.asked) return `${r.good ?? 0} of ${r.asked} blocks came back right`;
  return r.sent ? `up to date, ${r.sent} blocks sent` : "up to date";
}
