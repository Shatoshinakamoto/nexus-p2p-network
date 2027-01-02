// Tests for the workspace proxy (src/lib/workspaces.ts): only allow-listed routes, ids and query names are reachable,
// the user's own key signs the call, files are never served as pages, and errors carry no internals
// (CWE-918, CWE-639, CWE-79, CWE-209).
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/gateway-credentials", () => ({
  perUserKeysEnabled: vi.fn(() => true),
  userGatewayKey: vi.fn(async (id: string) => `key-of-${id}`),
}));
vi.mock("@/lib/gateway", () => ({ gatewayEnabled: vi.fn(() => true) }));
vi.mock("@/lib/config", () => ({ config: { gatewayUrl: "http://gw.test" } }));

import { callWorkspaces, mapWorkspaces, type Target } from "@/lib/workspaces";
import { perUserKeysEnabled } from "@/lib/gateway-credentials";

const hex = "0123456789abcdef0123456789abcdef";
const sp = `sp_${hex}`;
const run = `run_${hex}`;
const at = (s: string, m: string, q = "") => mapWorkspaces(s.split("/"), m, new URLSearchParams(q));

describe("mapWorkspaces", () => {
  it("maps the allowed routes", () => {
    const good: [string, string, string, string][] = [
      ["offers", "GET", "", "/v1/spaces/offers"],
      ["spaces", "GET", "", "/v1/spaces"],
      ["spaces", "POST", "", "/v1/spaces"],
      [`spaces/${sp}`, "DELETE", "", `/v1/spaces/${sp}`],
      [`spaces/${sp}/exec`, "POST", "", `/v1/spaces/${sp}/exec`],
      [`spaces/${sp}/preview`, "POST", "", `/v1/spaces/${sp}/preview`],
      [`spaces/${sp}/logs`, "GET", "service=web", `/v1/spaces/${sp}/logs?service=web`],
      [`spaces/${sp}/file`, "PUT", "path=a b/c.txt", `/v1/spaces/${sp}/file?path=a+b%2Fc.txt`],
      [`spaces/${sp}/archive`, "PUT", "path=src&format=zip", `/v1/spaces/${sp}/archive?path=src&format=zip`],
      [`snapshots/snap_${hex}`, "DELETE", "", `/v1/spaces/snapshots/snap_${hex}`],
      ["runs", "GET", `project_id=${hex}`, `/v1/agents/runs?project_id=${hex}`],
      [`runs/${run}/places`, "POST", "", `/v1/agents/runs/${run}/places`],
    ];
    for (const [s, m, q, want] of good) expect(at(s, m, q)?.path, `${m} ${s}`).toBe(want);
  });

  it("refuses every other shape and method", () => {
    const bad: [string, string][] = [
      ["spaces", "DELETE"], ["offers", "POST"], [`spaces/${sp}/exec`, "GET"], [`spaces/${sp.toUpperCase()}`, "GET"], ["spaces/sp_1", "GET"],
      [`spaces/${sp}/exec/more`, "POST"], ["spaces/../admin/keys", "GET"], [`spaces/${sp}%2f..`, "GET"], ["admin/keys", "GET"], ["", "GET"],
      [`snapshots/${sp}`, "DELETE"], [`runs/${run}/events`, "GET"], [`runs/${run}`, "DELETE"], ["toolkits/stats", "GET"], [`spaces/${sp}\n`, "GET"],
    ];
    for (const [s, m] of bad) expect(at(s, m), `${m} ${s}`).toBeNull();
  });

  it("drops unknown query names and refuses malformed values", () => {
    // SECURITY: the operator's list of everybody's workspaces stays out of reach.
    expect(at("spaces", "GET", "all=true")?.path).toBe("/v1/spaces");
    expect(at(`spaces/${sp}/files`, "GET", "path=a%26all%3Dtrue")?.path).toBe(`/v1/spaces/${sp}/files?path=a%26all%3Dtrue`);
    for (const q of ["path=a%00b", "path=a&path=b", `path=${"x".repeat(1025)}`]) expect(() => at(`spaces/${sp}/file`, "GET", q), q).toThrow();
    expect(() => at(`spaces/${sp}/archive`, "PUT", "format=rar")).toThrow();
  });
});

describe("callWorkspaces", () => {
  const f = vi.fn();
  const get: Target = { path: "/v1/spaces", flow: "json", timeoutMs: 1000, maxBody: 1 };
  beforeEach(() => { vi.stubGlobal("fetch", f); f.mockReset(); vi.mocked(perUserKeysEnabled).mockReturnValue(true); });
  afterEach(() => vi.unstubAllGlobals());

  it("signs with the user's own key and follows no redirect", async () => {
    f.mockResolvedValue(new Response(JSON.stringify({ data: [] }), { status: 202 }));
    const r = await callWorkspaces("u1", "GET", get, null);
    expect([r.status, await r.json()]).toEqual([202, { data: [] }]);
    const [url, init] = f.mock.calls[0];
    expect(url).toBe("http://gw.test/v1/spaces");
    expect(init.headers.Authorization).toBe("Bearer key-of-u1");
    expect(init.redirect).toBe("error");
  });

  it("fails closed without per-user keys", async () => {
    vi.mocked(perUserKeysEnabled).mockReturnValue(false);
    await expect(callWorkspaces("u1", "GET", get, null)).rejects.toMatchObject({ code: "per_user_keys_required" });
    expect(f).not.toHaveBeenCalled();
  });

  it("serves a file only as a download, whatever the provider says it is", async () => {
    f.mockResolvedValue(new Response("<script>alert(1)</script>", { headers: { "content-type": "text/html", "content-disposition": 'attachment; filename="a\u00e9<b>.html"', "set-cookie": "a=b" } }));
    const r = await callWorkspaces("u1", "GET", { ...get, flow: "download" }, null);
    expect(r.headers.get("content-type")).toBe("application/octet-stream");
    expect(r.headers.get("content-disposition")).toBe('attachment; filename="a__b_.html"');
    expect(r.headers.get("content-security-policy")).toContain("sandbox");
    expect(r.headers.get("set-cookie")).toBeNull();
    expect(await r.text()).toContain("alert");
  });

  it("reduces failures to a short message and code", async () => {
    f.mockResolvedValue(new Response(JSON.stringify({ error: { message: "x".repeat(900), code: "space_ended", stack: "secret" } }), { status: 410 }));
    const r = await callWorkspaces("u1", "GET", get, null);
    const t = await r.text();
    expect(r.status).toBe(410);
    expect(t).not.toContain("secret");
    expect(JSON.parse(t).error.message.length).toBe(300);
    f.mockResolvedValue(new Response("<html>boom", { status: 401 }));
    expect((await callWorkspaces("u1", "GET", { ...get, flow: "download" }, null)).status).toBe(502);
    f.mockRejectedValue(new Error("ECONNREFUSED internal-host"));
    await expect(callWorkspaces("u1", "GET", get, null)).rejects.toMatchObject({ code: "gateway_unreachable" });
  });
});
