// File: decentralized/gateway-core/src/node_dial.ts
// Purpose: where the gateway may connect when it calls a node that registered itself with an address
//   (POST /v1/nodes/register). Same rule, settings and refusal texts as the Go gateway's node_dial.go
//   (docs/features/node-endpoint-guard.md). The rule is applied twice:
//   - check(): the text of the endpoint, at registration;
//   - call(): the address the connection is really made to, for every connection. The text cannot decide this alone,
//     because a name resolves to whatever its owner says, and to something else the next time.
//   The operator's own backend (GATEWAY_OLLAMA_URL, the static node) is not a claim and is called with fetch.
// Inputs / trust boundaries: endpoint texts from nodes and DNS answers (untrusted); GATEWAY_ALLOW_PRIVATE_NODES and
//   GATEWAY_NODE_PRIVATE_HOSTS (operator). Outputs: a fetch Response, AddressError, or a fixed refusal text.
// Security controls: server-side request forgery (CWE-918, OWASP API7:2023, NIST SC-7, AC-4), checked on the connected address
//   (DNS rebinding, CWE-350, CWE-367); an endpoint is scheme, host and port only, so a node cannot choose the path, query
//   or credentials of the gateway's request (CWE-20, CWE-441); redirects are never followed (node:http never does,
//   CWE-601); private addresses are opened per host:port (NIST AC-6, CM-7); refusals are logged without the address
//   (NIST AU-2, CWE-532) and look like an unreachable node to clients (CWE-209).
// Dependencies: node:http, node:https, node:dns, node:net, node:stream. Not fetch: Node's fetch has no way to judge the
//   address it connects to.
import http from "node:http";
import https from "node:https";
import { lookup as dnsLookup, type LookupAddress, type LookupAllOptions } from "node:dns";
import { isIP, type LookupFunction } from "node:net";
import { Readable } from "node:stream";
import { addressAllowed, classifyAddress } from "./address_rule.js";

const MAX_ENDPOINT = 512;            // characters of a registered endpoint
export const MAX_PRIVATE_HOSTS = 32; // entries of GATEWAY_NODE_PRIVATE_HOSTS
const IDLE_MS = 4000;                // an idle connection to a node is closed after this time
const REFUSED_LOG_EVERY_MS = 60_000; // at most one log line about refused node addresses in this time (CWE-779)

/** Host names: labels of letters, digits, hyphen and underscore (container names use it), one optional trailing dot. */
const HOST_RE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.?$/;
/** Names that exist only to reach a cloud's metadata service. Their addresses are refused at connect time too. */
const METADATA_NAMES = new Set(["metadata", "metadata.google.internal", "metadata.goog"]);

/** The error of a connection that the rule refused. It carries no address, so it can be shown and logged. */
export class AddressError extends Error {
  readonly code = "EADDRNOTALLOWED";
  constructor() { super("destination address not allowed"); }
}

/** dns.lookup in the form that returns every address of a name. */
type Resolver = (host: string, opts: LookupAllOptions, cb: (err: NodeJS.ErrnoException | null, found: LookupAddress[]) => void) => void;

const bare = (host: string): string => host.replace(/^\[|\]$/g, "");
const undot = (host: string): string => host.replace(/\.$/, "");
const portOk = (p: string): boolean => /^[0-9]{1,5}$/.test(p) && Number(p) >= 1 && Number(p) <= 65535;

/** One spelling of host:port for comparing: lower case, an IP address as the URL parser writes it, IPv4-mapped as IPv4. */
function hostKey(host: string, port: string): string {
  let h = host.toLowerCase();
  if (isIP(h) === 6) {
    h = bare(new URL(`http://[${h}]`).hostname);
    const m = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
    if (m) { const n = [m[1], m[2]].map((x) => parseInt(x, 16)); h = [n[0] >> 8, n[0] & 255, n[1] >> 8, n[1] & 255].join("."); }
  }
  return `${h}|${Number(port)}`;
}

/** What a lower-case host without brackets is: "name", "never" or another class for an IP address, null for neither. */
function hostKind(host: string): "name" | ReturnType<typeof classifyAddress> | null {
  if (isIP(host)) return classifyAddress(host);
  // SECURITY: an allow-listed grammar, and no name whose last label is a number (127.1, 0x7f.1): resolvers read such
  // names as addresses (CWE-20).
  if (host.length > 253 || !HOST_RE.test(host) || /(^|\.)([0-9]+|0x[0-9a-f]*)$/.test(undot(host))) return null;
  return METADATA_NAMES.has(undot(host)) ? "never" : "name";
}

/** Splits host:port or [IPv6]:port in lower case; null when it is neither. */
function splitHostPort(s: string): { host: string; port: string | undefined } | null {
  const m = /^(\[[0-9a-f:.]+\]|[^:[\]]+)(?::(.*))?$/s.exec(s);
  if (!m || (m[1].startsWith("[") && isIP(bare(m[1])) !== 6)) return null;
  return { host: bare(m[1]), port: m[2] };
}

/** Which addresses a node that registered itself may have, and the client that keeps to it. */
export class NodeRule {
  private readonly hosts = new Set<string>();
  private readonly agents = [http, https].map((lib) => new lib.Agent({ keepAlive: true, maxFreeSockets: 32, timeout: IDLE_MS }));
  private loggedAt = -Infinity;

  /**
   * @param allowPrivate GATEWAY_ALLOW_PRIVATE_NODES: private addresses for every node.
   * @param hosts GATEWAY_NODE_PRIVATE_HOSTS: private addresses for these host:port pairs only.
   * @param resolve the system resolver; tests give their own.
   * @throws Error with a fixed text for a wrong entry. Security: the port is required, so an entry opens one service and
   *   not a whole machine (NIST CM-7); an address that no setting may open is an error (fail closed).
   */
  constructor(private readonly allowPrivate: boolean, hosts: readonly string[] = [], private readonly resolve: Resolver = dnsLookup) {
    if (hosts.length > MAX_PRIVATE_HOSTS) throw new Error(`must list at most ${MAX_PRIVATE_HOSTS} host:port entries`);
    hosts.forEach((entry, i) => {
      const hp = splitHostPort(entry.trim().toLowerCase());
      if (!hp || hp.port === undefined || !portOk(hp.port)) throw new Error(`entry ${i + 1} must be host:port`);
      const kind = hostKind(hp.host);
      if (!kind) throw new Error(`entry ${i + 1} must be a host name or IP address with its port`);
      if (kind === "never") throw new Error(`entry ${i + 1} names an address that is never allowed for a node`);
      this.hosts.add(hostKey(hp.host, hp.port));
    });
  }

  private isOpen(host: string, port: string): boolean { return this.allowPrivate || this.hosts.has(hostKey(host, port)); }

  /**
   * Reads a node's endpoint: http or https, a host, an optional port, and at most a bare "/" after it.
   * @returns the endpoint in its normal form (scheme://host[:port], lower case, no slash), or the reason for the node's
   *   operator, which never repeats the input.
   * Security: the gateway adds the path of each call itself; a path, query, fragment or user name would let a node choose
   *   more of the request than where it goes (CWE-20, CWE-441). For a name this is only the first check; call() judges
   *   the address behind it.
   */
  check(raw: unknown): { endpoint: string; problem?: undefined } | { endpoint?: undefined; problem: string } {
    const m = typeof raw === "string" && raw.length <= MAX_ENDPOINT ? /^([a-z][a-z0-9+.-]*):\/\/([^/?#\\]+)(.*)$/is.exec(raw) : null;
    if (!m) return { problem: "invalid endpoint" };
    const scheme = m[1].toLowerCase(), authority = m[2].toLowerCase();
    if ((scheme !== "http" && scheme !== "https") || authority.includes("@")) return { problem: "endpoint must be http(s) without credentials" };
    if (m[3] !== "" && m[3] !== "/") return { problem: "endpoint must be scheme, host and port only" };
    const hp = splitHostPort(authority);
    if (hp?.port !== undefined && !portOk(hp.port)) return { problem: "invalid endpoint port" };
    const kind = hp && hostKind(hp.host);
    if (!hp || !kind) return { problem: "endpoint host must be a name or a full IP address" };
    if (kind === "never") return { problem: "endpoint address not allowed" };
    const local = kind === "name" ? /(^|\.)localhost$/.test(undot(hp.host)) : kind !== "public";
    if (local && !this.isOpen(hp.host, hp.port ?? (scheme === "https" ? "443" : "80"))) return { problem: "private endpoints disabled" };
    return { endpoint: `${scheme}://${authority}` };
  }

  /**
   * The lookup function of one connection: only addresses that this host and port may have reach the socket.
   * Security: the socket connects to the addresses returned here and to no other, so nothing between the check and the
   * connection can change them (CWE-367). Metadata, link-local, multicast and reserved addresses never pass.
   */
  private lookup(open: boolean): LookupFunction {
    return (host, opts, cb) => this.resolve(host, { ...opts, all: true }, (err, found) => {
      if (err) return cb(err, "");
      const ok = found.filter((a) => addressAllowed(a.address, open));
      if (!ok.length) return cb(new AddressError(), "");
      if (opts.all) return cb(null, ok);
      cb(null, ok[0].address, ok[0].family);
    });
  }

  /**
   * POSTs body to a registered node.
   * @param endpoint the node's endpoint in the normal form of check(); path starts with "/"; signal ends the request
   *   (client gone, timeout), also while the answer is read.
   * @returns the answer once its headers are in; its body streams. A redirect is returned as it is, not followed.
   * @throws AddressError when no address of the host is allowed; the network error or abort reason otherwise.
   */
  call(endpoint: string, path: string, body: Uint8Array, headers: Record<string, string>, signal: AbortSignal): Promise<Response> {
    const u = new URL(endpoint + path); const host = bare(u.hostname); const secure = u.protocol === "https:";
    const open = this.isOpen(host, u.port || (secure ? "443" : "80"));
    return new Promise((resolve, reject) => {
      // SECURITY: Node asks the lookup function for names only, so an address in the endpoint is judged here (CWE-918).
      if (isIP(host) && !addressAllowed(host, open)) return reject(new AddressError());
      const req = (secure ? https : http).request({
        method: "POST", hostname: host, port: u.port || undefined, path: u.pathname, signal, lookup: this.lookup(open),
        // SECURITY: these agents only hold connections made through this function, so none is reused unchecked.
        agent: this.agents[secure ? 1 : 0], headers: { ...headers, "Content-Length": String(body.length) },
      }, (res) => {
        const status = res.statusCode ?? 0;
        if (status < 200 || status > 599) { res.destroy(); return reject(new Error("invalid status")); }
        // A Response with one of these codes takes no body.
        const empty = status === 204 || status === 205 || status === 304;
        if (empty) res.resume();
        resolve(new Response(empty ? null : Readable.toWeb(res) as ReadableStream<Uint8Array>, { status }));
      });
      req.on("error", reject);
      req.end(body);
    });
  }

  /**
   * Tells the operator when a call to a node failed because its address is not allowed.
   * Security: the name is allow-listed text and the address is left out (CWE-117, CWE-532); one line a minute at most.
   */
  note(name: string, err: unknown, now: number = performance.now()): void {
    if (!(err instanceof AddressError) || now - this.loggedAt < REFUSED_LOG_EVERY_MS) return;
    this.loggedAt = now;
    console.warn(`gateway: node ${name} was not called: its host leads to an address that nodes may not have here ` +
      "(GATEWAY_ALLOW_PRIVATE_NODES, GATEWAY_NODE_PRIVATE_HOSTS)");
  }

  /** Closes idle connections (gateway shutdown). */
  close(): void { for (const a of this.agents) a.destroy(); }
}
