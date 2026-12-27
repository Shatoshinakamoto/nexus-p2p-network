// File: client_ip.ts (identical in P2P-AI decentralized/directory/src and the private master repository, master/registry/src)
// Purpose: the client address the directory / master registry uses for per-source rate limits, per-source record caps
//   and the reach rendezvous' "own address" candidate check, also behind a reverse proxy or a Cloudflare Tunnel.
//   It is a port of the Go gateway's client_ip.go (P2P-AI-Gateways/Go/internal/gateway/client_ip.go), so the hub and
//   the registry that sit behind the same tunnel decide a client's address by the same rule.
// Settings (read in main.ts):
//   DIRECTORY_TRUSTED_PROXIES  empty (default: the connection's own address is always used) or up to 32 IP addresses or
//                              CIDR prefixes, comma-separated: the proxies whose forwarded client address is believed.
//   DIRECTORY_CLIENT_IP_HEADER x-forwarded-for (default) | cf-connecting-ip | x-real-ip: where a trusted proxy puts it.
// Inputs / trust boundaries: the forwarded header is attacker-controlled unless the TCP peer itself is a trusted proxy,
//   so it is read only then (CWE-348, CWE-290). Proxies the operator names are trusted.
// Why this file exists (finding P7-S1, docs/brainstorm/12): the earlier rule took the LEFTMOST X-Forwarded-For entry
//   from ANY peer whenever DIRECTORY_TRUST_PROXY=1. Cloudflare appends to a client-supplied X-Forwarded-For, so the
//   leftmost entry is whatever the client typed. A client could then (a) pick a fresh address per request and skip the
//   rate limit, (b) cycle 10,000 invented addresses to make the limiter's key map clear itself for everyone,
//   (c) dodge the per-source record caps (Sybil slot hogging) and (d) claim a victim's address as its "own" rendezvous
//   candidate, steering hole-punch packets at the victim (CWE-406).
// Security controls:
//   - Default off: without trusted proxies nothing a client sends changes its address (fail closed, CWE-636).
//   - /0 is refused: trusting everyone would let any client choose its address (CWE-348).
//   - X-Forwarded-For is read from the right: the first entry that is not itself a trusted proxy is the client
//     (the "rightmost untrusted" rule, OWASP ASVS V14), so entries a client typed in front are never used.
//   - A header over 1024 bytes, with more than 32 entries, repeated single-value headers, or any entry that is not a
//     bare IP address is ignored and the proxy's own address is used (CWE-20, CWE-400). Ports, zones and brackets are
//     refused.
// Dependencies: node:net only (BlockList for CIDR matching, isIP), no packages.

import { BlockList, isIP } from "node:net";

export const MAX_TRUSTED_PROXIES = 32;
export const MAX_FORWARDED_BYTES = 1024;
export const MAX_FORWARDED_ENTRIES = 32;
/** Header names a trusted proxy may use. SECURITY: allow-list, so a setting cannot name an arbitrary header. */
export const CLIENT_IP_HEADERS = ["x-forwarded-for", "cf-connecting-ip", "x-real-ip"] as const;
export type ClientIpHeader = (typeof CLIENT_IP_HEADERS)[number];

/** The parsed proxy setting: a CIDR matcher plus the entry count (BlockList cannot report its size). */
export interface TrustedProxies { list: BlockList; count: number }

/**
 * Turns "::ffff:1.2.3.4" into "1.2.3.4" so IPv4-mapped peers match IPv4 prefixes (Node reports dual-stack peers this way).
 * @param a an address string as Node prints it. @returns the plain address.
 */
export function unmap(a: string): string {
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(a);
  return m ? m[1] : a;
}

/**
 * Parses DIRECTORY_TRUSTED_PROXIES.
 * @param raw comma-separated IPs or CIDR prefixes ("" = none).
 * @returns the matcher, or null when the setting is empty.
 * @throws Error naming the setting only (never echoing its value) when an entry is malformed, /0, or there are more
 *   than MAX_TRUSTED_PROXIES entries. SECURITY: a bad setting stops start-up instead of trusting nothing silently.
 */
export function parseTrustedProxies(raw: string): TrustedProxies | null {
  const list = new BlockList();
  let count = 0;
  for (const part0 of raw.split(",")) {
    const part = part0.trim();
    if (!part) continue;
    const [addr0, bitsText, extra] = part.split("/");
    const addr = unmap(addr0);
    const fam = isIP(addr);
    if (extra !== undefined || fam === 0 || addr.includes("%")) throw new Error("DIRECTORY_TRUSTED_PROXIES must be IP addresses or CIDR prefixes, comma-separated");
    const type = fam === 4 ? "ipv4" : "ipv6";
    const max = fam === 4 ? 32 : 128;
    const bits = bitsText === undefined ? max : /^[0-9]{1,3}$/.test(bitsText) ? Number(bitsText) : NaN;
    if (!Number.isInteger(bits) || bits > max) throw new Error("DIRECTORY_TRUSTED_PROXIES must be IP addresses or CIDR prefixes, comma-separated");
    // SECURITY: trusting every address would let any client choose its own address (CWE-348).
    if (bits === 0) throw new Error("DIRECTORY_TRUSTED_PROXIES must not trust every address (/0)");
    list.addSubnet(addr, bits, type);
    count++;
  }
  if (count > MAX_TRUSTED_PROXIES) throw new Error(`DIRECTORY_TRUSTED_PROXIES: at most ${MAX_TRUSTED_PROXIES} entries`);
  return count === 0 ? null : { list, count };
}

/** Parses DIRECTORY_CLIENT_IP_HEADER. @throws Error for a name outside CLIENT_IP_HEADERS. */
export function parseClientIpHeader(raw: string): ClientIpHeader {
  const h = (raw || "x-forwarded-for").trim().toLowerCase();
  if (!(CLIENT_IP_HEADERS as readonly string[]).includes(h)) throw new Error("DIRECTORY_CLIENT_IP_HEADER must be x-forwarded-for, cf-connecting-ip or x-real-ip");
  return h as ClientIpHeader;
}

/** True when `a` (any form Node prints) is inside the trusted set. */
function isTrusted(t: TrustedProxies, a: string): boolean {
  const u = unmap(a);
  const fam = isIP(u);
  return fam !== 0 && t.list.check(u, fam === 4 ? "ipv4" : "ipv6");
}

/** One header entry: a bare IPv4 or IPv6 address and nothing else (no port, zone or brackets). */
function bareAddr(s: string): string | null {
  const v = unmap(s.trim());
  return isIP(v) !== 0 && !v.includes("%") ? v : null;
}

/**
 * The address used for one request's per-source limits.
 * @param peer the TCP peer address (req.socket.remoteAddress; "" when unknown).
 * @param headers the request headers as Node gives them (lower-case names; a repeated header may be an array).
 * @param trusted the parsed DIRECTORY_TRUSTED_PROXIES (null = none: the peer is always used).
 * @param header where a trusted proxy puts the client address.
 * @returns the client address, or the peer when the header is absent, malformed or the peer is not trusted; "?" when
 *   even the peer is unknown.
 * SECURITY: see the file header; every failure falls back to the peer, never to a header value (CWE-348, CWE-636).
 */
export function clientIp(peer: string | undefined, headers: Record<string, string | string[] | undefined>, trusted: TrustedProxies | null, header: ClientIpHeader = "x-forwarded-for"): string {
  const own = peer ? unmap(peer) : "?";
  if (!trusted || !peer || !isTrusted(trusted, peer)) return own;
  const raw = headers[header];
  const vals = raw === undefined ? [] : Array.isArray(raw) ? raw : [raw];
  const joined = vals.join(",");
  if (!joined || joined.length > MAX_FORWARDED_BYTES) return own;
  if (header !== "x-forwarded-for") {
    // Single-value headers are set (and overwritten) by the proxy itself: exactly one address.
    if (vals.length !== 1) return own;
    return bareAddr(vals[0]) ?? own;
  }
  const parts = joined.split(",");
  if (parts.length > MAX_FORWARDED_ENTRIES) return own;
  const addrs: string[] = [];
  for (const p of parts) { const a = bareAddr(p); if (!a) return own; addrs.push(a); }
  // SECURITY: right to left; the first address that is not a trusted proxy is the client (CWE-348).
  for (let i = addrs.length - 1; i >= 0; i--) if (!isTrusted(trusted, addrs[i])) return addrs[i];
  // Every entry is a trusted proxy: the leftmost one is the best we know.
  return addrs[0];
}

/**
 * The key per-source limits and caps count against (finding P7-S3, docs/brainstorm/12).
 * @param a a client address as clientIp() returns it.
 * @returns an IPv4 address unchanged; for IPv6, its /64 prefix as "x:x:x:x::/64" (lower case, zero-padding dropped);
 *   anything else unchanged.
 * SECURITY: one IPv6 subscriber or VPS usually gets a whole /64, i.e. 2^64 addresses. Counting each one separately
 * would let one client multiply its rate limit and per-source caps, or fill a bounded limiter map with fresh
 * keys (CWE-770, NIST SC-5). The full address is still used where the exact address matters, such as the
 * rendezvous' own-address check.
 */
export function rateKey(a: string): string {
  const s = unmap(a);
  if (isIP(s) !== 6) return s;
  const zone = s.indexOf("%");
  const x = zone >= 0 ? s.slice(0, zone) : s;
  const [head, tail = ""] = x.split("::");
  let groups: string[];
  if (x.includes("::")) {
    const h = head ? head.split(":") : [], t = tail ? tail.split(":") : [];
    // A trailing dotted IPv4 counts as two groups; it can only sit in the low 64 bits, so it never reaches the key.
    const tn = t.reduce((n, g) => n + (g.includes(".") ? 2 : 1), 0);
    groups = [...h, ...Array(Math.max(0, 8 - h.length - tn)).fill("0"), ...t];
  } else groups = x.split(":");
  return groups.slice(0, 4).map((g) => (parseInt(g, 16) || 0).toString(16)).join(":") + "::/64";
}
