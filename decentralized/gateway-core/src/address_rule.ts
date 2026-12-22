// File: address_rule.ts. The same text is in decentralized/gateway-core/src and decentralized/protocol/src (two packages
//   without dependencies on each other); a test in gateway-core compares them.
// Purpose: which addresses a connection may go to when somebody else supplied the destination: a node that registered
//   itself, an advert, a directory. The same rule as the Go package P2P-AI-Nodes/Go/netguard, and the same test vector
//   (netguard/testdata/address-classes.json).
// How it is used: in the `lookup` function of the socket that connects, so the address judged is the address connected
//   to. A check on the text of a URL cannot do that: a name can resolve to anything, and to something else next time.
// Inputs: addresses as the resolver gave them (untrusted). Outputs: a class.
// Security controls: server-side request forgery (CWE-918, OWASP API7:2023, NIST SC-7); an IPv4 address written inside
//   IPv6 is judged as the IPv4 address that is really reached (CWE-184); everything unknown is refused (CWE-636).
// Dependencies: node:net (address grammar) only. Every range, its reason and source: docs/files/address-rule.md.
import { isIPv4, isIPv6 } from "node:net";

/**
 * never: closed whatever the settings say. private: only with the operator's yes. special: documentation, benchmark and
 * protocol ranges, treated like private. public: ordinary public unicast.
 */
export type AddressClass = "never" | "private" | "special" | "public";
const ORDER: readonly AddressClass[] = ["never", "private", "special", "public"]; // most closed first
/** A range: the number of its first address and its prefix length. */
type Range = readonly [bigint, number];

/** The address as a number, or null for anything that is no plain address (fe80::1%eth0 has a zone, so it is none). */
function parse(ip: string): { bits: 32 | 128; n: bigint } | null {
  const v4 = (s: string): bigint => s.split(".").reduce((n, p) => (n << 8n) | BigInt(p), 0n);
  if (isIPv4(ip)) return { bits: 32, n: v4(ip) };
  if (!isIPv6(ip) || ip.includes("%")) return null;
  const cut = ip.lastIndexOf(":") + 1;
  const dotted = ip.includes(".") ? v4(ip.slice(cut)) : 0n; // the last 32 bits may be written as an IPv4 address
  const hex = ip.includes(".") ? `${ip.slice(0, cut)}${(dotted >> 16n).toString(16)}:${(dotted & 0xffffn).toString(16)}` : ip;
  const [head, tail] = hex.split("::").map((s) => (s ? s.split(":") : []));
  const groups = tail ? [...head, ...Array<string>(8 - head.length - tail.length).fill("0"), ...tail] : head;
  return { bits: 128, n: groups.reduce((n, g) => (n << 16n) | BigInt("0x" + g), 0n) };
}
const ranges = (...list: string[]): Range[] => list.map((r) => { const [a, len] = r.split("/"); return [parse(a)!.n, Number(len)]; });
const within = (n: bigint, bits: number, list: Range[]): boolean => list.some(([first, len]) => (n ^ first) >> BigInt(bits - len) === 0n);

// SECURITY: addresses no setting may open. The metadata services hand out credentials of the machine to anyone who can
// make it send a request (CWE-918, CWE-522); most are link-local, the others are listed one by one.
const NEVER4 = ranges(
  "0.0.0.0/8",          // "this network"; 0.0.0.0 reaches the local host on Linux
  "169.254.0.0/16",     // link-local: AWS, Google Cloud, Azure, Oracle Cloud and most other metadata services
  "224.0.0.0/4",        // multicast
  "240.0.0.0/4",        // reserved, and 255.255.255.255 broadcast
  "100.100.100.200/32", // Alibaba Cloud metadata, inside the carrier NAT range
  "168.63.129.16/32",   // Azure wire server: looks public, answers only the virtual machine it runs on
  "192.0.0.192/32");    // Oracle Cloud classic metadata, inside 192.0.0.0/24
const PRIVATE4 = ranges(
  "10.0.0.0/8",         // private (RFC 1918)
  "100.64.0.0/10",      // carrier NAT (RFC 6598); also used by VPN overlays
  "127.0.0.0/8",        // loopback
  "172.16.0.0/12",      // private (RFC 1918); Docker's default bridges
  "192.168.0.0/16");    // private (RFC 1918); home routers
const SPECIAL4 = ranges(
  "192.0.0.0/24",       // IETF protocol assignments
  "192.0.2.0/24",       // documentation
  "192.88.99.0/24",     // former 6to4 relay anycast
  "198.18.0.0/15",      // benchmarking
  "198.51.100.0/24",    // documentation
  "203.0.113.0/24");    // documentation
// SECURITY: metadata services that live in unique local space, so "private addresses are fine" must not open them.
const NEVER6 = ranges(
  "fd00:ec2::/32",          // AWS: metadata ::254, DNS ::253, time ::123
  "fd20:ce::254/128",       // Google Cloud metadata on IPv6-only machines
  "fd00:c1::a9fe:a9fe/128", // Oracle Cloud metadata on IPv6-only networks
  "fd00:42::42/128",        // Scaleway metadata
  "64:ff9b:1::/48");        // local-use NAT64 (RFC 8215): where the IPv4 part sits is the network's choice
const PRIVATE6 = ranges(
  "::1/128",            // loopback
  "fc00::/7",           // unique local
  "fec0::/10");         // site-local (deprecated, still private)
const SPECIAL6 = ranges(
  "2001::/23",          // IETF protocol assignments: ORCHID, benchmarking; Teredo is judged by its IPv4 parts first
  "2001:db8::/32",      // documentation
  "3fff::/20");         // documentation
// SECURITY: an IPv6 address is public only inside global unicast; the rest of the space is refused (allow rule).
const GLOBAL6 = ranges("2000::/3");
const MAPPED = ranges("::ffff:0:0/96");    // RFC 4291: the last 32 bits are the IPv4 address reached
const NAT64 = ranges("64:ff9b::/96");      // RFC 6052: the same
const SIX_TO_FOUR = ranges("2002::/16");   // RFC 3056: bits 16-47 are the IPv4 address of the tunnel's end
const TEREDO = ranges("2001::/32");        // RFC 4380: server IPv4, and the client's IPv4 inverted

function classify4(n: bigint): AddressClass {
  if (within(n, 32, NEVER4)) return "never"; // SECURITY: before the private ranges, which contain some of these
  if (within(n, 32, PRIVATE4)) return "private";
  return within(n, 32, SPECIAL4) ? "special" : "public";
}

/**
 * The class of an IP address in text form.
 * Security: IPv4 addresses inside IPv6 (IPv4-mapped, NAT64, 6to4, Teredo) are judged as the IPv4 address the connection
 * would really reach. A tunnel address (6to4, Teredo) is never public: it reaches wherever the tunnel's end sends it.
 * Everything that is no plain address, and every IPv6 range outside global unicast that is not listed, is "never".
 */
export function classifyAddress(ip: string): AddressClass {
  const a = parse(ip);
  if (!a) return "never";
  if (a.bits === 32) return classify4(a.n);
  const inner = (shift: bigint, invert = 0n): AddressClass => classify4(((a.n >> shift) & 0xffffffffn) ^ invert);
  const closest = (...cs: AddressClass[]): AddressClass => ORDER[Math.min(...cs.map((c) => ORDER.indexOf(c)))];
  const is = (list: Range[]): boolean => within(a.n, 128, list);
  if (is(MAPPED) || is(NAT64)) return inner(0n);
  if (is(SIX_TO_FOUR)) return closest("private", inner(80n));
  if (is(TEREDO)) return closest("private", inner(64n), inner(0n, 0xffffffffn));
  if (is(NEVER6)) return "never";
  if (is(PRIVATE6)) return "private";
  if (is(SPECIAL6)) return "special";
  return is(GLOBAL6) ? "public" : "never"; // SECURITY: link-local, multicast, unallocated space (fail closed, CWE-636)
}

/** Whether a connection to ip may be made: public always, private and special only with allowPrivate, never not at all. */
export function addressAllowed(ip: string, allowPrivate: boolean): boolean {
  const c = classifyAddress(ip);
  return c === "public" || (allowPrivate && c !== "never");
}
