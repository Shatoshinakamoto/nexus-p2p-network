// File: decentralized/gateway/src/allow.ts
// Purpose: network allow-list for the operator routes added by this layer (DGW_ADMIN_ALLOW). Default: loopback only, as the
//   design asks ("loopback or allow-listed network only by default"). Applies to /v1/admin/overview*, /v1/admin/decentralized
//   and /v1/admin/recommendations*; it is IN ADDITION to the admin key, never instead of it (defence in depth, NIST AC-3, SC-7).
// Inputs: the TCP peer address of the request, the operator's list. Output: allowed or not. Fails closed on a bad address.
// Note: behind a reverse proxy the peer is the proxy, so list the proxy's address and let the proxy restrict clients.
import net from "node:net";

const LOOPBACK = ["127.0.0.0/8", "::1/128"];

export class AllowList {
  private list = new net.BlockList();
  /**
   * @param entries IPs or CIDR ranges.
   * @param name the setting name used in error messages (default DGW_ADMIN_ALLOW).
   * @param loopback add loopback (default true, for the admin routes); false for lists that must name every range.
   * @param minPrefix [ipv4, ipv6] smallest prefix accepted, so a list cannot be made "everything" by accident
   *   (default [0, 0] = any). SECURITY: refuses over-broad ranges where a setting asks for it (CWE-183).
   */
  constructor(entries: string[], name = "DGW_ADMIN_ALLOW", loopback = true, minPrefix: [number, number] = [0, 0]) {
    for (const e of [...(loopback ? LOOPBACK : []), ...entries]) {
      const pieces = e.split("/");
      if (pieces.length > 2) throw new Error(name + " entries must be IP addresses or CIDR ranges");
      const [addr, bits] = pieces;
      const fam = net.isIPv4(addr) ? "ipv4" : net.isIPv6(addr) ? "ipv6" : null;
      if (!fam) throw new Error(name + " entries must be IP addresses or CIDR ranges");
      if (bits === undefined) this.list.addAddress(addr, fam);
      else {
        const n = Number(bits); const max = fam === "ipv4" ? 32 : 128; const min = fam === "ipv4" ? minPrefix[0] : minPrefix[1];
        if (!/^\d{1,3}$/.test(bits) || !Number.isInteger(n) || n < 0 || n > max) throw new Error("bad CIDR prefix in " + name);
        if (n < min) throw new Error(name + " ranges must be /" + min + " or narrower");
        this.list.addSubnet(addr, n, fam);
      }
    }
  }
  allows(peer: string | undefined): boolean {
    if (!peer) return false;
    const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(peer); const a = m ? m[1] : peer; // IPv4-mapped IPv6
    const fam = net.isIPv4(a) ? "ipv4" : net.isIPv6(a) ? "ipv6" : null;
    return fam !== null && this.list.check(a, fam);
  }
}
