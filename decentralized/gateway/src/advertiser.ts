// File: decentralized/gateway/src/advertiser.ts
// Purpose: this gateway's discovery identity and publisher (ADR-021 phase 1c, TypeScript side): loads or creates the
//   Ed25519 discovery key, builds and signs the advertisement with the shared protocol library, and POSTs it to the
//   directories the operator listed. Also answers the signed latency probe.
// Inputs: the base gateway's registry (node counts and model names only), DecentralizedConfig. Outputs: HTTPS POSTs.
// Security controls:
//   - key file is created owner-only (0600, flag wx) and refused when group/other can read it on POSIX (CWE-732);
//   - only coarse numbers and model names leave the gateway, never node ids, endpoints or addresses (CWE-200);
//   - directories are POSTed with redirects refused, a short timeout and the connect-time address check of the shared
//     library (connectLookup: a directory name that resolves, or later rebinds, to a private address is refused);
//     answers are never used or logged (CWE-918, CWE-367, CWE-532);
//   - DGW_DISCOVERY_PRIVATE_ALLOW (INSECURE — DEV ONLY, test stacks): the advert POST alone may reach the listed private
//     ranges; loopback and every other private address stay refused (directoryLookup);
//   - a failed send is kept (last_error in the admin view) and logged once per directory and reason, as one sanitized
//     line naming only the configured directory URL and a fixed reason word (CWE-117, CWE-532, NIST AU-3);
//   - the advert is signed by the shared library, so Go, TypeScript and the directory agree byte for byte (CWE-347).
// Dependencies: p2p-decentralized-protocol (same repo), node:fs, node:http and node:https.
import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { lookup as dnsLookup, type LookupAddress, type LookupOptions } from "node:dns";
import net, { type LookupFunction } from "node:net";
import { randomBytes } from "node:crypto";
import http from "node:http";
import https from "node:https";
import { GatewayKey, signAdvert, answerProbe, connectLookup, addressAllowed, addressBlocked, type Advert, type ProbeReply } from "p2p-decentralized-protocol";
import { AllowList } from "./allow.js";
import type { Registry } from "p2p-gateway/core";
import type { DecentralizedConfig } from "./config.js";

export const ADVERT_TTL_S = 3600;

/** Loads the 32-byte seed (64 hex chars) from keyFile, or creates it. @throws Error on an unsafe or malformed file. */
export function loadOrCreateKey(path: string): GatewayKey {
  if (!existsSync(path)) {
    // SECURITY: wx = fail if it exists (no overwrite race), 0600 = owner only (CWE-732, CWE-367).
    writeFileSync(path, randomBytes(32).toString("hex") + "\n", { flag: "wx", mode: 0o600 });
  }
  const st = statSync(path);
  if (!st.isFile()) throw new Error("discovery key file must be a regular file");
  if (process.platform !== "win32" && (st.mode & 0o077) !== 0) throw new Error("discovery key file must not be readable by group or others");
  const hex = readFileSync(path, "utf8").trim();
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error("discovery key file must hold 64 hex characters"); // never echo the content
  return new GatewayKey(Buffer.from(hex, "hex"));
}

/**
 * The connect-time address check for the advert POST. Without privateAllow it is the shared connectLookup. With it, a
 * blocked (private) address is accepted only when it is inside one of the operator's listed ranges and is not loopback;
 * one address outside them refuses the whole answer, as connectLookup does (CWE-918, CWE-367).
 */
export function directoryLookup(allowPrivate: boolean, privateAllow: AllowList | null): LookupFunction {
  if (allowPrivate || !privateAllow) return connectLookup(allowPrivate);
  return (host, opts, cb) => dnsLookup(host, opts as LookupOptions, (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => {
    if (err) return (cb as any)(err);
    const list = Array.isArray(address) ? address : [{ address, family: family ?? 0 }];
    const ok = (a: string) => {
      if (!addressBlocked(a)) return true;
      // SECURITY: a cloud metadata, link-local or reserved address is never reachable, whatever the list says (CWE-918).
      if (!addressAllowed(a, true)) return false;
      const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(a); const v = m ? m[1] : a;
      // SECURITY: loopback is never reachable this way, whatever the list says (CWE-918).
      if ((net.isIPv4(v) && v.startsWith("127.")) || v === "::1") return false;
      return privateAllow.allows(v);
    };
    if (list.length === 0 || !list.every((a) => ok(a.address))) {
      const e = new Error("address not allowed") as NodeJS.ErrnoException; e.code = "EADDRNOTALLOWED";
      return (cb as any)(e);
    }
    (cb as any)(null, address, family);
  });
}

/** A fixed reason word for a failed send, from the error's code; never the message text (CWE-117, CWE-209). */
export function sendErrorReason(e: unknown): string {
  const code = (e as NodeJS.ErrnoException | undefined)?.code ?? "";
  const known: Record<string, string> = {
    EADDRNOTALLOWED: "address_not_allowed", ENOTFOUND: "dns_not_found", EAI_AGAIN: "dns_temporary_failure",
    ECONNREFUSED: "connection_refused", ECONNRESET: "connection_reset", ETIMEDOUT: "timeout", EHOSTUNREACH: "host_unreachable",
    ENETUNREACH: "network_unreachable", DEPTH_ZERO_SELF_SIGNED_CERT: "tls_untrusted_certificate",
    UNABLE_TO_VERIFY_LEAF_SIGNATURE: "tls_untrusted_certificate", SELF_SIGNED_CERT_IN_CHAIN: "tls_untrusted_certificate",
    CERT_HAS_EXPIRED: "tls_certificate_expired", ERR_TLS_CERT_ALTNAME_INVALID: "tls_name_mismatch",
  };
  if (known[code]) return known[code];
  if (e instanceof Error && e.message === "timeout") return "timeout";
  return "send_failed";
}

/**
 * POSTs a JSON body and resolves with the status code only (the answer is drained, never read).
 * Security: no redirects are followed (node:http never does), the socket is not pooled (agent: false) and connects only
 * to an address connectLookup allowed (CWE-918, CWE-367, CWE-601); 10 s timeout (CWE-400).
 */
function postStatus(url: string, body: string, lookup: LookupFunction): Promise<number> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "https:" ? https : http;
    const data = Buffer.from(body);
    const req = lib.request(u, { method: "POST", agent: false, lookup, timeout: 10000,
      headers: { "Content-Type": "application/json", "Content-Length": data.length } }, (res) => { res.resume(); resolve(res.statusCode ?? 0); });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end(data);
  });
}

export interface DirectoryState { url: string; lastStatus: number; lastAttemptUnix: number; lastOkUnix: number; lastError: string }

export class Advertiser {
  readonly key: GatewayKey;
  readonly dirs: DirectoryState[];
  private lastSeq = 0;
  private timer?: NodeJS.Timeout;
  private readonly lookup: LookupFunction;
  /** Last logged reason per directory, so a failure that repeats every interval is logged once (log flooding, CWE-779). */
  private loggedReason = new Map<string, string>();
  constructor(private cfg: DecentralizedConfig, private registry: Registry, private identity: { nodeGatewayId: string; nodePublicKeyHex: string },
    private allowPrivate = false, private clock: () => number = () => Math.floor(Date.now() / 1000)) {
    this.key = loadOrCreateKey(cfg.keyFile);
    this.dirs = cfg.directories.map((url) => ({ url: url.replace(/\/+$/, ""), lastStatus: 0, lastAttemptUnix: 0, lastOkUnix: 0, lastError: "" }));
    const pa = cfg.discoveryPrivateAllow ?? [];
    this.lookup = directoryLookup(allowPrivate, pa.length ? new AllowList(pa, "DGW_DISCOVERY_PRIVATE_ALLOW", false, [16, 48]) : null);
    if (pa.length) console.warn("discovery: DGW_DISCOVERY_PRIVATE_ALLOW is set (INSECURE — DEV ONLY): adverts may be posted to private ranges " + pa.join(","));
  }

  /** Coarse summary: model names and node counts per trust level. Offline nodes are not counted. */
  summary(): Advert["summary"] {
    const models = new Set<string>(); const nodes = { private: 0, trusted: 0, public: 0 };
    for (const n of this.registry.nodes.values()) {
      if (!this.registry.online(n)) continue;
      nodes[n.trust]++;
      for (const m of n.models) models.add(m);
    }
    return { models: [...models].sort().slice(0, 64).map((m) => m.slice(0, 128)), nodes, region: this.cfg.region };
  }

  /** Signs a fresh advertisement. The sequence is the issue time, raised above the last one within the same second. */
  advertText(): string {
    const now = this.clock();
    const seq = Math.max(now, this.lastSeq + 1); this.lastSeq = seq;
    const base = this.cfg.publicUrl.replace(/\/+$/, "");
    return signAdvert(this.key, {
      endpoints: { api: base + "/", attach: this.cfg.attachUrl.replace(/\/+$/, "") + "/", probe: base + "/v1/probe" },
      seq, issued_at: now, expires_at: now + ADVERT_TTL_S,
      node_gateway_id: this.identity.nodeGatewayId, node_public_key: this.identity.nodePublicKeyHex,
      enrollment: "closed", offers_public: false, hub_url: "", hub_public_key: "",
      summary: this.summary(), terms_url: this.cfg.termsUrl, contact: this.cfg.contact,
    }, this.allowPrivate);
  }

  /** POSTs one fresh advertisement to every directory. Only status codes are kept. */
  async publishOnce(): Promise<void> {
    let text: string;
    try { text = this.advertText(); } catch { console.error("discovery: advertisement not published (invalid settings)"); return; }
    await Promise.all(this.dirs.map(async (d) => {
      d.lastAttemptUnix = this.clock(); d.lastStatus = 0;
      let reason = "";
      try {
        // SECURITY: no redirects and the connect-time address check, so a directory cannot steer the POST to an
        // internal host, by a redirect or by rebinding its name (CWE-918, CWE-601, CWE-367).
        const status = await postStatus(d.url + "/v1/adverts", text, this.lookup);
        d.lastStatus = status;
        if (status >= 200 && status < 300) d.lastOkUnix = this.clock();
        else reason = "http_" + status;
      } catch (e) {
        reason = sendErrorReason(e); // status stays 0
      }
      d.lastError = reason;
      // SECURITY: one line per change of reason; the URL is the operator's own setting and the reason a fixed word,
      // so no answer text, key or advert content reaches the log (CWE-117, CWE-532).
      if (this.loggedReason.get(d.url) !== reason) {
        this.loggedReason.set(d.url, reason);
        if (reason) console.error("discovery: advertisement to " + JSON.stringify(d.url) + " failed: " + reason +
          (reason === "address_not_allowed" ? " (the directory resolves to a private address; production refuses it, a test stack may set DGW_DISCOVERY_PRIVATE_ALLOW)" : ""));
        else console.log("discovery: advertisement to " + JSON.stringify(d.url) + " accepted");
      }
    }));
  }

  start(): void {
    void this.publishOnce();
    this.timer = setInterval(() => { void this.publishOnce(); }, this.cfg.intervalSec * 1000);
    this.timer.unref();
  }
  stop(): void { if (this.timer) clearInterval(this.timer); }

  probe(nonce: string): ProbeReply | null { return answerProbe(this.key, nonce, this.clock()); }

  /** Admin view: id, settings summary and the last result per directory (no advert text, no key material). */
  status(): Record<string, unknown> {
    return { enabled: true, gateway_id: this.key.id, public_key: this.key.publicKey.toString("base64"), interval_sec: this.cfg.intervalSec,
      public_url: this.cfg.publicUrl, directories: this.dirs.map((d) => ({ url: d.url, last_status: d.lastStatus, last_error: d.lastError, last_attempt_unix: d.lastAttemptUnix, last_ok_unix: d.lastOkUnix })) };
  }
}
