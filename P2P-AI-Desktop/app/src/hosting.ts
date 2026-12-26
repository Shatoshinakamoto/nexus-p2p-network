/**
 * hosting.ts -- the pure logic of the "Storage and sites" page (no DOM, no React), run under `node --test`.
 *
 * Purpose: turn the saved limits (bytes) into what a person types (GiB, MiB per second, one line per time) and back, with one
 * plain sentence when something is missing; and put the answers of `p2phost` into words.
 * Trust boundary: what the person typed, and JSON from our own program. Rust and p2phost check every value again; the checks
 * here only give a better message earlier (CWE-20, CWE-602).
 * Security: nothing here builds HTML; the page renders every value as React text (CWE-79).
 */
import type { HostingDone, HostingLimits } from "./ipc.ts";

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
  const wrong = hours.find((h) => !/^(daily|(sun|mon|tue|wed|thu|fri|sat)([-,](sun|mon|tue|wed|thu|fri|sat))*) \d\d:\d\d-\d\d:\d\d$/.test(h));
  if (wrong !== undefined) return no(`"${wrong}" is not a time. Write it like: mon-fri 18:00-08:00`);
  return {
    ok: true,
    limits: { folders, keep_free_bytes: keep, upload_per_day_bytes: day, upload_bytes_per_second: second, hours, owners,
      relays: lines(d.relays), hole_punching: d.holePunching, show_sites: d.showSites },
  };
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
