// File: decentralized/gateway/src/peers.ts
// Purpose: the admin's view of OTHER gateways (ADR-021 section 5.1, phase 4c): reads signed adverts from the directories
//   the operator listed, verifies each with the shared protocol library, measures latency itself with a signed probe, and
//   keeps what it observed. It never fetches a remote gateway's node list (a stranger owes us none) and holds no special
//   right anywhere: nothing here connects for work.
// Inputs: directory and probe answers (untrusted). Outputs: a list of verified peers for the admin overview.
// Security controls: https endpoints only (protocol endpoint rules) and the RESOLVED address is checked at connect time
//   by the shared rule (connectLookup), so DNS rebinding cannot reach internal hosts (CWE-918); no redirects (CWE-601); size and
//   time caps (CWE-400); adverts verified before use, signature before time (CWE-345); latency measured here, never read
//   from an advert (CWE-294).
//   What it observed (first seen, probe counts) can be kept in a small state file so a restart does not reset every
//   peer to "new"; the file holds public ids and counters only, is written 0600 with an atomic rename, is size-capped
//   and strictly validated on load (CWE-20, CWE-770); a damaged file is ignored, never trusted.
// Dependencies: node:http/https/net/fs, p2p-decentralized-protocol (also the shared address rule).
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import { addressBlocked, connectLookup, verifyAdvert, verifyProbe, newNonce, isDevOrchestrator, type Advert } from "p2p-decentralized-protocol";

export interface Peer {
  gateway_id: string; api: string; region: string; enrollment: string; offers_public: boolean; terms_url: string;
  models: string[]; nodes: Advert["summary"]["nodes"]; median_ms: number | null; probe_ok: number; probe_fail: number; seen_unix: number; advert_expires_unix: number;
  /** When THIS gateway first saw the peer (age is a weak reputation signal: a throw-away key is always young). */
  first_seen_unix: number;
  /** Share of this gateway's own probes the peer answered correctly, 0-1; null until 3 probes. Measured here, never advertised. */
  reliability: number | null;
  /** Share of the LAST 20 probes answered, 0-1; null until 3 probes. A long good history cannot hide a peer that went bad. */
  reliability_recent: number | null;
  /** true when the directories could not be reached and this is the last good record (kept until its advert expires). */
  stale: boolean;
}

/**
 * GET with a size cap, a timeout, no redirects and the shared address check (connectLookup) unless allowPrivate (tests).
 * SECURITY: Node asks a lookup function for names only, so an address in the URL is judged here (CWE-918).
 */
export function safeGet(url: string, maxBytes: number, allowPrivate = false, timeoutMs = 8000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "https:" ? https : http;
    const literal = u.hostname.replace(/^\[|\]$/g, "");
    if (!allowPrivate && isIP(literal) && addressBlocked(literal)) { reject(new Error("request failed")); return; }
    // agent false: a connection of its own, so no pooled socket made without the check is used.
    const req = lib.get(url, { lookup: connectLookup(allowPrivate), agent: false, timeout: timeoutMs, headers: { Accept: "application/json" } }, (res) => {
      if (res.statusCode !== 200) { res.resume(); reject(new Error("status " + res.statusCode)); return; }
      const chunks: Buffer[] = []; let n = 0;
      res.on("data", (ch: Buffer) => { n += ch.length; if (n > maxBytes) { req.destroy(); reject(new Error("too large")); return; } chunks.push(ch); });
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", () => reject(new Error("read failed")));
    });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", () => reject(new Error("request failed")));
  });
}

/** recent: outcomes of the last RECENT probes, oldest first, "1" answered and "0" failed (optional in files written before it existed). */
interface Observed { first: number; last: number; ok: number; fail: number; recent?: string }
const RECENT = 20;
const MAX_HISTORY = 5000;
const MAX_STATE_BYTES = 1 << 20;

/**
 * Reads the peer state file. Returns an empty map when the file is missing, too large, not the expected shape, or holds
 * any entry that fails validation (40-hex id, whole non-negative counters, times not in the future).
 * SECURITY: the file is local but is still treated as untrusted input (CWE-20); it can only change the "first seen" and
 * "answered" figures an admin reads, never which gateway is contacted or trusted.
 */
export function loadHistory(file: string, now: number): Map<string, Observed> {
  const out = new Map<string, Observed>();
  try {
    const raw = readFileSync(file);
    if (raw.length > MAX_STATE_BYTES) return out;
    const doc = JSON.parse(raw.toString("utf8")) as { version?: unknown; peers?: unknown };
    if (doc?.version !== 1 || typeof doc.peers !== "object" || doc.peers === null || Array.isArray(doc.peers)) return out;
    const entries = Object.entries(doc.peers as Record<string, unknown>);
    if (entries.length > MAX_HISTORY) return out;
    const int = (v: unknown, max: number) => typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= max;
    for (const [id, v] of entries) {
      const o = v as Observed;
      if (!/^[0-9a-f]{40}$/.test(id) || typeof o !== "object" || o === null || !int(o.first, now + 300) || !int(o.last, now + 300) || o.first > o.last || !int(o.ok, 1e9) || !int(o.fail, 1e9) ||
          (o.recent !== undefined && (typeof o.recent !== "string" || !/^[01]{0,20}$/.test(o.recent)))) return new Map();
      out.set(id, { first: o.first, last: o.last, ok: o.ok, fail: o.fail, recent: o.recent ?? "" });
    }
  } catch { return new Map(); }
  return out;
}

export class PeerView {
  private peers = new Map<string, Peer>();
  /** What this gateway observed per peer id: first seen, last seen and probe counts. Bounded by MAX_HISTORY. */
  private history = new Map<string, Observed>();
  private timer?: NodeJS.Timeout;
  lastRefreshUnix = 0; lastErrors: Record<string, string> = {};
  /**
   * @param stateFile optional path (DGW_PEER_STATE_FILE) where the observations survive a restart; "" keeps them in memory.
   * SECURITY: the file is read once here with a size cap and every entry is validated; anything unexpected drops the
   * whole file (observations start fresh) instead of loading partly trusted data.
   */
  constructor(private dirs: string[], private selfId: () => string, private allowPrivate = false, private probes = 3, private clock: () => number = () => Math.floor(Date.now() / 1000), private stateFile = "") {
    if (stateFile) this.history = loadHistory(stateFile, this.clock());
  }

  /** Writes the observations with an atomic rename (0600). A failed write is reported once per refresh and never stops the view. */
  private save(): void {
    if (!this.stateFile) return;
    try {
      const tmp = this.stateFile + ".tmp";
      writeFileSync(tmp, JSON.stringify({ version: 1, peers: Object.fromEntries(this.history) }), { mode: 0o600 });
      renameSync(tmp, this.stateFile);
    } catch { this.lastErrors["peer state file"] = "write failed"; }
  }

  async refresh(): Promise<void> {
    const errors: Record<string, string> = {}; const best = new Map<string, Advert>();
    for (const d of this.dirs) {
      let list: unknown;
      try { list = JSON.parse((await safeGet(d.replace(/\/+$/, "") + "/v1/adverts", 2 << 20, this.allowPrivate)).toString("utf8")); } catch { errors[d] = "directory unreachable or invalid"; continue; }
      const adverts = (list as { adverts?: unknown })?.adverts;
      if (!Array.isArray(adverts) || adverts.length > 500) { errors[d] = "bad directory answer"; continue; }
      for (const text of adverts) {
        if (typeof text !== "string") continue;
        const v = verifyAdvert(text, this.clock(), this.allowPrivate);
        if (!v.ok) { const k = "advert from " + d; errors[k] = errors[k] && !errors[k].split(",").includes(v.error) ? errors[k] + "," + v.error : (errors[k] ?? v.error); continue; } // reason codes only, never record text
        // ADR-039: a dev-orchestrator is one developer's private hub, never a peer gateway; skip it.
        if (isDevOrchestrator(v.advert)) continue;
        const cur = best.get(v.advert.gateway_id);
        if (!cur || v.advert.seq > cur.seq) best.set(v.advert.gateway_id, v.advert);
      }
    }
    // SECURITY/availability: when EVERY directory failed (outage, or a hostile network blocking them) keep the last good
    // records until their own adverts expire, flagged stale, instead of showing an empty list. Nothing is added from a
    // failed fetch, so an attacker who blocks the directory can hide peers for at most one advert lifetime, never invent one.
    if (this.dirs.length > 0 && this.dirs.every((d) => errors[d] !== undefined)) {
      const kept = new Map<string, Peer>();
      for (const [id, p] of this.peers) if (p.advert_expires_unix > this.clock()) kept.set(id, { ...p, stale: true });
      this.peers = kept; this.lastRefreshUnix = this.clock(); this.lastErrors = errors;
      return;
    }
    const next = new Map<string, Peer>();
    for (const [id, a] of best) {
      if (id === this.selfId()) continue;
      const c = this.history.get(id) ?? { first: this.clock(), last: this.clock(), ok: 0, fail: 0 }; this.history.set(id, c);
      const ms = await this.probe(a);
      if (ms === null) c.fail++; else c.ok++;
      c.last = this.clock();
      c.recent = ((c.recent ?? "") + (ms === null ? "0" : "1")).slice(-RECENT); // sliding window, fixed size
      const n = c.ok + c.fail; const rn = c.recent.length;
      next.set(id, { reliability_recent: rn >= 3 ? Math.round((c.recent.split("1").length - 1) / rn * 100) / 100 : null, first_seen_unix: c.first, reliability: n >= 3 ? Math.round((c.ok / n) * 100) / 100 : null, stale: false, gateway_id: id, api: a.endpoints.api, region: a.summary.region, enrollment: a.enrollment, offers_public: a.offers_public, terms_url: a.terms_url,
        models: a.summary.models, nodes: a.summary.nodes, median_ms: ms, probe_ok: c.ok, probe_fail: c.fail, seen_unix: this.clock(), advert_expires_unix: a.expires_at });
    }
    // Bounded (CWE-770): beyond MAX_HISTORY the peers not seen for the longest time are forgotten first, so flooding the
    // directory with throw-away keys cannot push out the record of a peer that is still listed.
    if (this.history.size > MAX_HISTORY) {
      const old = [...this.history.entries()].sort((x, y) => x[1].last - y[1].last);
      for (const [id] of old.slice(0, this.history.size - MAX_HISTORY)) this.history.delete(id);
    }
    this.peers = next; this.lastRefreshUnix = this.clock(); this.lastErrors = errors;
    this.save();
  }

  private async probe(a: Advert): Promise<number | null> {
    const key = Buffer.from(a.public_key, "base64"); const rtts: number[] = [];
    for (let i = 0; i < this.probes; i++) {
      const nonce = newNonce(); const t0 = performance.now();
      try {
        const body = await safeGet(a.endpoints.probe + "?nonce=" + nonce, 2048, this.allowPrivate, 5000);
        const rtt = performance.now() - t0;
        if (!verifyProbe(JSON.parse(body.toString("utf8")), nonce, key, a.gateway_id, this.clock())) return null;
        rtts.push(rtt);
      } catch { return null; }
    }
    rtts.sort((x, y) => x - y);
    return Math.round(rtts[Math.floor(rtts.length / 2)] * 10) / 10;
  }

  list(): Peer[] { return [...this.peers.values()].sort((a, b) => (a.median_ms ?? Infinity) - (b.median_ms ?? Infinity) || a.gateway_id.localeCompare(b.gateway_id)); }
  start(intervalSec = 300): void { void this.refresh().catch(() => {}); this.timer = setInterval(() => { void this.refresh().catch(() => {}); }, intervalSec * 1000); this.timer.unref(); }
  stop(): void { if (this.timer) clearInterval(this.timer); }
}
