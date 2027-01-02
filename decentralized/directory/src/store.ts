// File: decentralized/directory/src/store.ts
// Purpose: in-memory advertisement store for the discovery directory (design section 5.3).
// Security controls: only advertisements that pass verifyAdvert are stored (CWE-345); the higher seq wins and an
//   equal or lower seq is refused (replay, CWE-294); record count is capped and expired records are dropped
//   (CWE-770); nothing here fetches a URL a publisher names (no SSRF, CWE-918). State is rebuilt as gateways
//   re-publish, so the directory needs no disk.
//   NR-17 (docs/brainstorm/21): per-person caps. A publish may name an operator (the signed-in person, checked in
//   operator.ts); one operator holds at most `maxPerOperator` gateway ids and `maxOrchPerOperator` Dev-Orchestrators
//   at once (ADR-039 choice O5: one each by default). `limits: false` (DIRECTORY_RATE_LIMITS=off) turns the
//   per-source and per-operator caps off; the record cap stays, because it protects the process (CWE-400).
//   ADR-039 M5: a Dev-Orchestrator is listed only with a signed-in operator (choice O5), so one person cannot list
//   hubs under throw-away keys; `orchNeedsOperator: false` (DIRECTORY_ORCH_WITHOUT_OPERATOR=allow) lifts that for a
//   private network or a test. `verified()` names the ids whose current record came with an operator, so nodes can
//   help only account-verified Dev-Orchestrators. That list is this directory's own statement, not part of the
//   signed records (a node trusts it as far as it trusts the directory it chose).
import { createHash } from "node:crypto";
import { Advert, shouldReplace, verifyAdvert, AdvertError, isDevOrchestrator } from "../../protocol/src/index.js";

export type PublishResult = { ok: true; id: string } | { ok: false; error: AdvertError | "stale_seq" | "full" | "source_limit" | "operator_limit" | "orchestrator_limit" | "operator_required" };

/** Per-person caps (NR-17). 0 turns one cap off. */
export interface OperatorCaps { maxPerOperator: number; maxOrchPerOperator: number }

export class Store {
  /** Counts changes to the stored records, so [`listing`] knows when its copy is stale. */
  private rev = 0;
  private cached?: { rev: number; list: string[]; verified: string[]; etag: string };
  private records = new Map<string, { advert: Advert; text: string; source: string; operator: string }>();
  /** Distinct gateway ids each publishing source currently holds (bounded by the record cap). */
  private held = new Map<string, number>();
  /** Gateway ids and Dev-Orchestrators each operator currently holds (bounded by the record cap). */
  private opHeld = new Map<string, { all: number; orch: number }>();
  /**
   * @param max maximum number of distinct gateways kept (default 5000).
   * @param allowPrivate INSECURE — DEV ONLY.
   * @param maxPerSource most distinct gateway ids one source address may hold at once (default 20; 0 = no limit).
   *   SECURITY: advertisements cost nothing to sign, so without this one source could fill every slot with throw-away
   *   keys and lock honest gateways out (Sybil slot hogging, CWE-770). A source can still refresh the ids it holds.
   * @param caps per-operator caps (NR-17; defaults 3 gateways and 1 Dev-Orchestrator per person).
   * @param limits false = DIRECTORY_RATE_LIMITS=off: no per-source and no per-operator caps.
   *   SECURITY-WARNING: only for a private network or a test; the public master keeps it on.
   * @param orchNeedsOperator true (default): a Dev-Orchestrator record without a signed-in operator is refused
   *   (ADR-039 O5, NIST IA-2). SECURITY-WARNING: false is for a private network or a test only.
   */
  constructor(private max = 5000, private allowPrivate = false, private maxPerSource = 20,
    private caps: OperatorCaps = { maxPerOperator: 3, maxOrchPerOperator: 1 }, private limits = true,
    private orchNeedsOperator = true) {}

  /**
   * Verifies and stores advertisement text.
   * @param now unix seconds
   * @param source publisher address ("" = unknown, not limited)
   * @param operator the signed-in person who runs the gateway ("" = none; operator.ts checked it before)
   */
  publish(text: string, now: number, source = "", operator = ""): PublishResult {
    const r = verifyAdvert(text, now, this.allowPrivate);
    if (!r.ok) return r;
    const a = r.advert;
    this.sweep(now);
    const cur = this.records.get(a.gateway_id);
    if (!shouldReplace(cur?.advert, a)) return { ok: false, error: "stale_seq" };
    // SECURITY: refuse a new id when full; existing gateways can still refresh (no eviction by an attacker, CWE-770).
    if (!cur && this.records.size >= this.max) return { ok: false, error: "full" };
    // SECURITY: a new id counts against the source that publishes it; refreshing an id keeps its original source.
    if (this.limits && !cur && source && this.maxPerSource > 0 && (this.held.get(source) ?? 0) >= this.maxPerSource) return { ok: false, error: "source_limit" };
    // SECURITY (NR-17): per-person caps. Charged when the id is new, moves to another person, or becomes a
    // Dev-Orchestrator; a gateway refreshing an advert it already holds is never refused by a cap it fits (CWE-770).
    const orch = isDevOrchestrator(a);
    // SECURITY (ADR-039 M5, choice O5): a Dev-Orchestrator is listed only for a signed-in person, so the per-person
    // cap of one applies and nodes can tell who stands behind it (NIST IA-2, CWE-770).
    if (orch && !operator && this.orchNeedsOperator) return { ok: false, error: "operator_required" };
    const prevOrch = cur ? isDevOrchestrator(cur.advert) : false;
    const changed = !cur || cur.operator !== operator || prevOrch !== orch;
    if (changed && operator && this.limits) {
      const h = this.opHeld.get(operator) ?? { all: 0, orch: 0 };
      const same = !!cur && cur.operator === operator;
      const all = h.all - (same ? 1 : 0), orchs = h.orch - (same && prevOrch ? 1 : 0);
      if (this.caps.maxPerOperator > 0 && all >= this.caps.maxPerOperator) return { ok: false, error: "operator_limit" };
      if (orch && this.caps.maxOrchPerOperator > 0 && orchs >= this.caps.maxOrchPerOperator) return { ok: false, error: "orchestrator_limit" };
    }
    if (!cur && source) this.held.set(source, (this.held.get(source) ?? 0) + 1);
    if (changed) {
      if (cur) this.releaseOp(cur.operator, prevOrch);
      this.chargeOp(operator, orch);
    }
    this.records.set(a.gateway_id, { advert: a, text, source: cur ? cur.source : source, operator });
    this.rev += 1;
    return { ok: true, id: a.gateway_id };
  }

  /** Gateway ids and Dev-Orchestrators one operator holds now (for tests and the admin view). */
  heldBy(operator: string, now: number): { all: number; orch: number } {
    this.sweep(now);
    return { ...(this.opHeld.get(operator) ?? { all: 0, orch: 0 }) };
  }

  private chargeOp(operator: string, orch: boolean): void {
    if (!operator) return;
    const h = this.opHeld.get(operator) ?? { all: 0, orch: 0 };
    h.all += 1; if (orch) h.orch += 1;
    this.opHeld.set(operator, h);
  }

  private releaseOp(operator: string, orch: boolean): void {
    if (!operator) return;
    const h = this.opHeld.get(operator);
    if (!h) return;
    h.all -= 1; if (orch) h.orch -= 1;
    if (h.all <= 0) this.opHeld.delete(operator);
  }

  /**
   * The list, the operator-verified ids and their ETag, rebuilt only after a record was stored or expired. Sorting and
   * hashing every record on each request cost about 8 ms at 5,000 records, also when the answer was 304 (CWE-400).
   * The returned arrays are shared between callers and must not be changed.
   * @param now unix seconds
   */
  listing(now: number): { list: string[]; verified: string[]; etag: string } {
    this.sweep(now);
    if (this.cached?.rev !== this.rev) {
      const list = this.list(now);
      const verified = this.verified(now);
      const etag = '"' + createHash("sha256").update(list.join("\n") + "\n#" + verified.join(",")).digest("hex").slice(0, 32) + '"';
      this.cached = { rev: this.rev, list, verified, etag };
    }
    return this.cached;
  }

  /** Returns the stored advertisement texts that are still valid at `now`, ordered by gateway id (stable ETag). */
  list(now: number): string[] {
    this.sweep(now);
    return [...this.records.keys()].sort().map((k) => this.records.get(k)!.text);
  }

  /**
   * Gateway ids whose current, unexpired record was published with a checked operator (ADR-039 M5), sorted.
   * @param now unix seconds. Never names the operator itself (pairwise ids stay here, CWE-359).
   */
  verified(now: number): string[] {
    this.sweep(now);
    return [...this.records.entries()].filter(([, v]) => v.operator !== "").map(([k]) => k).sort();
  }

  private sweep(now: number): void {
    for (const [k, v] of this.records) if (now >= v.advert.expires_at) { this.records.delete(k); this.release(v.source); this.releaseOp(v.operator, isDevOrchestrator(v.advert)); this.rev += 1; }
  }

  private release(source: string): void {
    if (!source) return;
    const n = (this.held.get(source) ?? 0) - 1;
    if (n > 0) this.held.set(source, n); else this.held.delete(source);
  }
}
