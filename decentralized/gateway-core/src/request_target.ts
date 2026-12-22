// File: decentralized/gateway-core/src/request_target.ts
// Purpose: reads the target of an incoming HTTP request (the middle word of "GET /v1/models HTTP/1.1") for every server
//   of the TypeScript gateways: the client API (server.ts, ../../gateway/src/dgateway.ts) and the node listener
//   (../../gateway/src/node_attach.ts).
// Trust boundary: the target is typed by anybody who can open a connection, before any key is checked.
// Security controls: `new URL("//", base)` throws, and a throw outside a handler's try block ends the whole Node.js
//   process, so one malformed request line stopped the gateway for everybody (CWE-248, CWE-400, NIST SC-5, SI-10).
//   A target that starts with two slashes is refused as well: a URL parser reads "//any/v1/admin" as the path "/v1/admin"
//   of a host named "any", while a proxy in front of the gateway sees another path and lets it through (CWE-436).
// Dependencies: none (the WHATWG URL parser that Node.js brings).

/** Stand-in for the scheme and host that a request line leaves out; nothing is ever sent to it. */
const BASE = "http://x";

/**
 * The parsed target of a request.
 * @param target `req.url` as Node.js gives it: normally a path with an optional query; untrusted
 * @returns the URL (use `pathname` and `searchParams` only, the host means nothing), or null when the target is not a
 *   path that begins with exactly one slash and not a full http(s) address either; the caller answers 400
 */
export function requestUrl(target: string | undefined): URL | null {
  const t = target ?? "/";
  // SECURITY: the parser treats a backslash like a slash, so "/\" is refused together with "//" (CWE-436).
  if (/^\/[/\\]/.test(t)) return null;
  try { return new URL(t, BASE); } catch { return null; }
}
