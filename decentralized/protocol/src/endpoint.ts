// File: decentralized/protocol/src/endpoint.ts
// Purpose: validates an endpoint URL taken from an advertisement before any node or gateway connects to it.
// Security controls: CWE-918 (SSRF: no loopback, private, link-local or metadata addresses), CWE-319 (HTTPS only),
//   CWE-522 (no userinfo in URLs), CWE-601 (no fragments). validateEndpoint checks hostnames by form only; a
//   connecting party also checks the resolved address at connect time with connectLookup() below (DNS rebinding,
//   CWE-367): the gateway's directory, peer and advert clients and the TypeScript node's discovery client do.
// Dependencies: node:net (types), node:dns (system resolver) and address_rule.ts (the shared address rule).

import type { LookupFunction } from "node:net";
import { lookup as dnsLookup, type LookupAddress, type LookupOptions } from "node:dns";
import { addressAllowed } from "./address_rule.js";

// What an advert may write in an endpoint. Every implementation refuses the same texts, so this list stays as it is; what a
// connection may reach is address_rule.ts (addressBlocked below).
const PRIVATE_V4 = [
  [0, 0, 0, 0, 8], [10, 0, 0, 0, 8], [100, 64, 0, 0, 10], [127, 0, 0, 0, 8], [169, 254, 0, 0, 16],
  [172, 16, 0, 0, 12], [192, 0, 0, 0, 24], [192, 168, 0, 0, 16], [198, 18, 0, 0, 15], [224, 0, 0, 0, 4], [240, 0, 0, 0, 4],
];

function v4ToInt(h: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some((x) => x > 255)) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}

function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h.startsWith("[")) return true; // IPv6 literals are refused (fail closed); use a hostname
  const n = v4ToInt(h);
  if (n !== null) {
    return PRIVATE_V4.some(([a, b, c, d, bits]) => {
      const net = (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      return ((n & mask) >>> 0) === ((net & mask) >>> 0);
    });
  }
  if (/^\d+$/.test(h.replace(/\./g, ""))) return true; // odd numeric forms (decimal, octal, short) are refused
  return false;
}

/**
 * A STUN server as an advert lists it (ADR-026 rendezvous-only adverts, 2026-12-07): `host:port`, the host a DNS name
 * or a public IPv4 address (the same private-host rules as endpoints, no IPv6 literal), the port 1-65535.
 * @param s candidate entry; @param allowPrivate INSECURE — DEV ONLY: allows private hosts for lab setups.
 * @returns true when the entry is acceptable. SECURITY: allow-list format (CWE-20); no private targets (CWE-918).
 */
export function validStunServer(s: unknown, allowPrivate = false): boolean {
  if (typeof s !== "string" || s.length === 0 || s.length > 260) return false;
  const m = /^([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):([0-9]{1,5})$/.exec(s);
  if (!m) return false;
  const port = Number(m[2]);
  if (!(port >= 1 && port <= 65535)) return false;
  return allowPrivate || !isPrivateHost(m[1]);
}

/**
 * @param url candidate endpoint; @param allowPrivate INSECURE — DEV ONLY: lets lab setups use loopback and plain http.
 * @returns the normalised URL string, or null when it is not acceptable.
 */
export function validateEndpoint(url: unknown, allowPrivate = false): string | null {
  if (typeof url !== "string" || url.length === 0 || url.length > 256) return null;
  let u: URL;
  try { u = new URL(url); } catch { return null; }
  if (u.username || u.password || u.hash) return null;
  if (u.protocol !== "https:" && !(allowPrivate && u.protocol === "http:")) return null;
  if (!allowPrivate && isPrivateHost(u.hostname)) return null;
  return u.toString();
}

// ---- connect-time check (DNS rebinding)
// A hostname that passed validateEndpoint can still resolve to a private address, or to a public one first and a
// private one later (DNS rebinding). connectLookup() is a `net`/`http` lookup function: the socket connects only to
// addresses it returns, and it returns only public ones, so the check and the connect see the same address
// (CWE-918, CWE-367, NIST SC-7). Pass it with `agent: false` (or an agent of its own) so a pooled socket made
// without the check is never reused.

/**
 * @returns true for a resolved address an endpoint connection must never reach: everything that is not ordinary public
 * unicast (address_rule.ts), and anything that is not an IP address. SECURITY: fail closed (CWE-918, CWE-636).
 */
export const addressBlocked = (ip: string): boolean => !addressAllowed(ip, false);

/**
 * A lookup function that resolves with the system resolver and fails when any returned address is blocked.
 * @param allowPrivate INSECURE — DEV ONLY: lets private addresses pass for lab setups (the same flag validateEndpoint
 *   takes). Cloud metadata, link-local, multicast and reserved addresses stay blocked.
 * @returns a function for the `lookup` option of http(s).request, net.connect or tls.connect.
 */
export function connectLookup(allowPrivate = false): LookupFunction {
  return (host, opts, cb) => dnsLookup(host, opts as LookupOptions, (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => {
    if (err) return (cb as any)(err);
    const list = Array.isArray(address) ? address : [{ address, family: family ?? 0 }];
    // SECURITY: one blocked address refuses the whole answer, so a mixed public+private reply cannot be raced (CWE-367).
    if (list.length === 0 || list.some((a) => !addressAllowed(a.address, allowPrivate))) {
      const e = new Error("address not allowed") as NodeJS.ErrnoException; e.code = "EADDRNOTALLOWED";
      return (cb as any)(e);
    }
    (cb as any)(null, address, family);
  });
}
