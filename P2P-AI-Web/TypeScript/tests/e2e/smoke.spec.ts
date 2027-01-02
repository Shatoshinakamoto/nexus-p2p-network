import { test, expect, request as pwRequest, type APIRequestContext } from "@playwright/test";
import { base32Decode, totp } from "../../src/lib/totp";

const BASE = "http://127.0.0.1:3111";
const ADMIN = { email: "admin@e2e.test", password: "e2e-admin-password-123" };
const uniq = () => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

async function session(path: "login" | "register", body: Record<string, string>) {
  const ctx = await pwRequest.newContext({ baseURL: BASE });
  const r = await ctx.post(`/api/auth/${path}`, { data: body });
  expect(r.ok(), await r.text()).toBeTruthy();
  const { csrf } = await r.json();
  return { ctx, csrf: csrf as string, h: { "x-csrf-token": csrf as string } };
}
const makeUser = () => { const e = `u${uniq()}@e2e.test`; return session("register", { email: e, name: "E2E", password: "user-password-12345" }).then((s) => ({ ...s, email: e })); };

test.describe("security & access control", () => {
  test("security headers are present", async ({ request }) => {
    const r = await request.get("/login");
    const h = r.headers();
    expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(h["x-content-type-options"]).toBe("nosniff");
    expect(h["x-frame-options"]).toBe("DENY");
    expect(h["x-powered-by"]).toBeUndefined();
  });

  test("pages get a fresh nonce CSP without unsafe-inline scripts; APIs get deny-all", async ({ request, page }) => {
    // SECURITY regression test for the nonce CSP (CWE-79): see docs/features/content-security-policy.md.
    const scriptSrc = (csp: string) => csp.split(";").map((d) => d.trim()).find((d) => d.startsWith("script-src ")) ?? "";
    const a = (await request.get("/login")).headers()["content-security-policy"];
    const b = (await request.get("/login")).headers()["content-security-policy"];
    expect(scriptSrc(a)).toMatch(/'nonce-[A-Za-z0-9+/]{22}==' 'strict-dynamic'/);
    expect(scriptSrc(a)).not.toContain("unsafe-inline");
    expect(scriptSrc(a)).not.toContain("unsafe-eval");
    expect(a).not.toBe(b); // a new nonce per request
    expect((await request.get("/api/health")).headers()["content-security-policy"]).toContain("default-src 'none'");
    // A client cannot choose its own nonce: a spoofed request header is overwritten.
    const spoofed = (await request.get("/login", { headers: { "content-security-policy": "script-src 'unsafe-inline'", "x-nonce": "AAAAAAAAAAAAAAAAAAAAAA==" } })).headers()["content-security-policy"];
    expect(spoofed).not.toContain("AAAAAAAAAAAAAAAAAAAAAA==");
    // The page still works under the policy, and an injected inline event handler (classic XSS payload) is blocked.
    const violations: string[] = [];
    page.on("console", (m) => { if (/Content Security Policy/i.test(m.text())) violations.push(m.text()); });
    await page.goto("/login");
    await expect(page.locator("input[type=email]")).toBeVisible();
    expect(violations).toEqual([]);
    const ran = await page.evaluate(async () => {
      (window as unknown as { __xss: number }).__xss = 0;
      const d = document.createElement("div");
      d.innerHTML = '<img src="x" onerror="window.__xss=1">';
      document.body.appendChild(d);
      await new Promise((r) => setTimeout(r, 300));
      return (window as unknown as { __xss: number }).__xss;
    });
    expect(ran).toBe(0);
  });

  test("anonymous API access is rejected; health is public", async ({ request }) => {
    expect((await request.get("/api/health")).status()).toBe(200);
    // Inference readiness is its own endpoint and discloses verdicts only (no hosts, keys or node names).
    const inf = await request.get("/api/health/inference");
    expect(inf.status()).toBe(200);
    const body = await inf.json();
    expect(body).toMatchObject({ status: "ready", mode: "built-in", checks: { peers: "ok", models: "ok", engine: "ok" } });
    expect(JSON.stringify(body)).not.toMatch(/https?:|127\.0\.0\.1|key/i);
    expect((await request.get("/api/projects")).status()).toBe(401);
    expect((await request.post("/api/v1/chat/completions", { data: {} })).status()).toBe(401);
  });

  test("results relay: anonymous is refused, a user without a gateway gets a clear 503, bad ids never reach a gateway", async ({ request }) => {
    const id = "0123456789abcdef0123456789abcdef";
    expect((await request.get("/api/artifacts")).status()).toBe(401);
    expect((await request.get(`/api/artifacts/${id}/download`)).status()).toBe(401);
    const u = await makeUser();
    const list = await u.ctx.get("/api/artifacts");
    expect(list.status()).toBe(503);
    expect((await list.json()).error.code).toBe("gateway_disabled");
    expect((await u.ctx.get("/api/artifacts/not-an-id/download")).status()).toBe(400);
    expect((await u.ctx.get(`/api/artifacts/${id}/download`)).status()).toBe(503);
  });

  test("regular users cannot reach admin APIs; admin can", async () => {
    const u = await makeUser();
    expect((await u.ctx.get("/api/peers")).status()).toBe(403);
    expect((await u.ctx.get("/api/users")).status()).toBe(403);
    expect((await u.ctx.patch("/api/settings", { data: {}, headers: u.h })).status()).toBe(403);
    const a = await session("login", ADMIN);
    expect((await a.ctx.get("/api/peers")).status()).toBe(200);
    const clusters = await (await a.ctx.get("/api/clusters")).json();
    expect(clusters.clusters).toHaveLength(4);
  });

  test("CSRF: mutating cookie requests need the token and same origin", async () => {
    const u = await makeUser();
    expect((await u.ctx.post("/api/projects", { data: { name: "x" } })).status()).toBe(403);
    expect((await u.ctx.post("/api/projects", { data: { name: "x" }, headers: { ...u.h, origin: "https://evil.example" } })).status()).toBe(403);
    expect((await u.ctx.post("/api/projects", { data: { name: "ok" }, headers: u.h })).status()).toBe(201);
  });

  test("bad credentials give a generic error", async ({ request }) => {
    const r = await request.post("/api/auth/login", { data: { email: "nobody@e2e.test", password: "wrong-password" } });
    expect(r.status()).toBe(401);
    expect(JSON.stringify(await r.json())).not.toMatch(/stack|sqlite|at /i);
  });

  test("users cannot read each other's conversations (IDOR)", async () => {
    const a = await makeUser(); const b = await makeUser();
    const c = await (await a.ctx.post("/api/conversations", { data: { title: "secret" }, headers: a.h })).json();
    expect((await b.ctx.get(`/api/conversations/${c.id}`)).status()).toBe(404);
    expect((await a.ctx.get(`/api/conversations/${c.id}`)).status()).toBe(200);
  });
});

test.describe("network policies", () => {
  test("peer model slots are capped at 2", async () => {
    const a = await session("login", ADMIN);
    const { peers } = await (await a.ctx.get("/api/peers")).json();
    const { models } = await (await a.ctx.get("/api/models")).json();
    const gpuPeer = peers.find((p: { vram_gb: number }) => p.vram_gb >= 24);
    const r = await a.ctx.patch(`/api/peers/${gpuPeer.id}`, { data: { models: models.slice(0, 3).map((m: { id: string }) => m.id) }, headers: a.h });
    expect(r.status()).toBeGreaterThanOrEqual(400);
  });

  test("enrolling a machine returns a one-time token and a pending peer", async () => {
    const u = await makeUser();
    const r = await u.ctx.post("/api/join", { data: { label: "Rig" }, headers: u.h });
    expect(r.status()).toBe(201);
    const { token, command } = await r.json();
    expect(command).toContain("peer-agent");
    const hb = await (await pwRequest.newContext({ baseURL: BASE })).post("/api/gateway/heartbeat", { data: { vramGb: 12, ramGb: 32, cpuCores: 8 }, headers: { Authorization: `Bearer ${token}` } });
    expect(hb.status()).toBe(200);
    const body = await hb.json();
    expect(body.adminStatus).toBe("pending");
    expect(body.assignedModels).toEqual([]);
    expect((await (await pwRequest.newContext({ baseURL: BASE })).post("/api/gateway/heartbeat", { data: {}, headers: { Authorization: "Bearer p2p_peer_invalidinvalidinvalid" } })).status()).toBe(401);
  });
});

test.describe("compatible APIs, tools and caps", () => {
  async function apiKey(s: { ctx: APIRequestContext; h: Record<string, string> }) {
    const r = await s.ctx.post("/api/api-keys", { data: { name: "e2e" }, headers: s.h });
    return (await r.json()).key as string;
  }
  async function firstModel(ctx: APIRequestContext) {
    const j = await (await ctx.get("/api/models")).json();
    return j.models.find((m: { available: boolean }) => m.available).tag as string;
  }

  test("OpenAI-compatible completion returns usage; tools are returned, not executed", async () => {
    const u = await makeUser();
    const key = await apiKey(u);
    const model = await firstModel(u.ctx);
    const anon = await pwRequest.newContext({ baseURL: BASE, extraHTTPHeaders: { Authorization: `Bearer ${key}` } });
    const r = await anon.post("/api/v1/chat/completions", { data: { model, messages: [{ role: "user", content: "Say hi" }], stream: false } });
    expect(r.status(), await r.text()).toBe(200);
    const j = await r.json();
    expect(j.choices[0].message.content.length).toBeGreaterThan(0);
    expect(j.usage.total_tokens).toBe(j.usage.prompt_tokens + j.usage.completion_tokens);

    const t = await anon.post("/api/v1/chat/completions", {
      data: { model, messages: [{ role: "user", content: "weather in Paris?" }], stream: false, tool_choice: "required",
        tools: [{ type: "function", function: { name: "get_weather", description: "Weather", parameters: { type: "object", properties: { city: { type: "string" } } } } }] },
    });
    const tj = await t.json();
    expect(tj.choices[0].finish_reason).toBe("tool_calls");
    expect(tj.choices[0].message.tool_calls[0].function.name).toBe("get_weather");

    // X-P2P-Project applies one of the caller's own projects (R-030). Same user and key as above: registration and
    // sign-in share one per-IP rate limit, so the suite should not add accounts.
    const p = await u.ctx.post("/api/projects", { data: { name: "API project", instructions: "Answer in one word." }, headers: u.h });
    expect(p.status()).toBe(201);
    const { id } = await p.json();
    const withProject = await anon.post("/api/v1/chat/completions", { data: { model, messages: [{ role: "user", content: "hi" }] }, headers: { "X-P2P-Project": id } });
    expect(withProject.status(), await withProject.text()).toBe(200);
    // SECURITY: an id that is not one of the caller's projects is refused (BOLA, CWE-639); a malformed one is 400.
    const unknown = await anon.post("/api/v1/chat/completions", { data: { model, messages: [{ role: "user", content: "hi" }] }, headers: { "X-P2P-Project": crypto.randomUUID() } });
    expect(unknown.status()).toBe(404);
    const bad = await anon.post("/api/chat", { data: { model, stream: false, p2p_project: "not-a-uuid", messages: [{ role: "user", content: "hi" }] } });
    expect(bad.status()).toBe(400);
  });

  test("Ollama-compatible endpoints work", async () => {
    const u = await makeUser();
    const key = await apiKey(u);
    const model = await firstModel(u.ctx);
    const c = await pwRequest.newContext({ baseURL: BASE, extraHTTPHeaders: { Authorization: `Bearer ${key}` } });
    expect((await (await c.get("/api/tags")).json()).models.length).toBeGreaterThan(0);
    const r = await (await c.post("/api/chat", { data: { model, stream: false, messages: [{ role: "user", content: "hi" }] } })).json();
    expect(r.done).toBe(true);
    expect(r.message.content.length).toBeGreaterThan(0);
    expect(r.eval_count).toBeGreaterThan(0);
  });

  test("monthly token cap returns 429 for users but never for admins", async () => {
    const a = await session("login", ADMIN);
    const u = await makeUser();
    const { users } = await (await a.ctx.get("/api/users")).json();
    const id = users.find((x: { email: string }) => x.email === u.email).id;
    expect((await a.ctx.patch(`/api/users/${id}`, { data: { monthlyTokenCap: 1 }, headers: a.h })).status()).toBe(200);
    const model = await firstModel(u.ctx);
    const r = await u.ctx.post("/api/ui/chat", { data: { model, prompt: "hello there", conversationId: null, projectId: null }, headers: u.h });
    expect(r.status()).toBe(429);
    const ok = await a.ctx.post("/api/ui/chat", { data: { model, prompt: "hello admin", conversationId: null, projectId: null }, headers: a.h });
    expect(ok.status()).toBe(200);
  });
});

test.describe("browser UI", () => {
  test("landing, sign-in gate, user chat with stage progress and admin nav", async ({ page }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "NEXUS P2P Network" })).toBeVisible();
    await page.goto("/app");
    await expect(page).toHaveURL(/\/login/);

    await page.getByRole("button", { name: /Create an account/ }).click();
    await page.getByLabel("Name").fill("Browser User");
    await page.getByLabel("Email").fill(`b${uniq()}@e2e.test`);
    await page.getByLabel("Password").fill("browser-password-123");
    await page.getByRole("button", { name: "Register" }).click();
    // A new account starts on Getting started (R-031) with nothing done yet.
    await expect(page).toHaveURL(/\/app\/welcome$/);
    await expect(page.getByRole("heading", { name: "Getting started" })).toBeVisible();
    await expect(page.getByTestId("onboarding-progress")).toHaveText("0 of 4 done");
    await expect(page.getByTestId("step-chat")).toHaveAttribute("data-done", "false");
    await expect(page.getByTestId("admin-steps")).toHaveCount(0);
    const nav = page.getByRole("navigation", { name: "Main" });
    await expect(nav.getByRole("link", { name: "Join the network" })).toBeVisible();
    await expect(nav.getByRole("link", { name: "Peers & models" })).toHaveCount(0);
    await nav.getByRole("link", { name: "Chat", exact: true }).click();
    await expect(page).toHaveURL(/\/app$/);

    await page.getByLabel("Message").fill("Hello network");
    await page.getByRole("button", { name: "Send" }).click();
    await expect(page.getByTestId("msg-assistant").last()).not.toHaveText(/^…?$/, { timeout: 30_000 });
    await expect(page.getByText(/tokens ·/)).toBeVisible({ timeout: 30_000 });

    // The first chat now shows as done.
    await nav.getByRole("link", { name: "Getting started" }).click();
    await expect(page.getByTestId("step-chat")).toHaveAttribute("data-done", "true");
    await expect(page.getByTestId("onboarding-progress")).toHaveText("1 of 4 done");

    // Projects: the card shows the API header, and "Open chat" opens the chat with the project selected (R-030).
    await nav.getByRole("link", { name: "Projects" }).click();
    await page.getByRole("button", { name: "New project" }).click();
    // exact: the licence panel on this page also has a "Licence profile name" field.
    await page.getByLabel("Name", { exact: true }).fill("Pirates");
    await page.getByLabel("Instructions").fill("Answer like a pirate.");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByTestId("project-header")).toContainText("X-P2P-Project: ");
    await page.getByRole("button", { name: "Open chat" }).click();
    await expect(page).toHaveURL(/\/app\?project=[0-9a-f-]{36}$/);
    await expect(page.getByLabel("Project")).toHaveValue(/^[0-9a-f-]{36}$/);
    await expect(page.getByLabel("Project").locator("option:checked")).toHaveText("Pirates");

    await nav.getByRole("link", { name: "Join the network" }).click();
    await page.getByLabel("Machine name").fill("My PC");
    await page.getByRole("button", { name: "Get command" }).click();
    await expect(page.getByTestId("enroll-result")).toContainText("peer-agent");

    await page.goto("/app/admin");
    await expect(page).toHaveURL(/\/app$/);
  });

  test("two-factor authentication: enroll on the Security page, then sign in with a code", async ({ page }) => {
    // SECURITY regression test for MFA (docs/features/mfa.md): the password alone is not enough afterwards.
    const violations: string[] = [];
    page.on("console", (m) => { if (/Content Security Policy/i.test(m.text())) violations.push(m.text()); });
    const email = `m${uniq()}@e2e.test`;
    const password = "mfa-browser-password-123";
    await page.goto("/login");
    await page.getByRole("button", { name: /Create an account/ }).click();
    await page.getByLabel("Name").fill("MFA User");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Register" }).click();
    await expect(page).toHaveURL(/\/app\/welcome$/);

    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Security" }).click();
    await page.getByLabel("Your password").fill(password);
    await page.getByRole("button", { name: "Set up" }).click();
    const secret = base32Decode((await page.getByTestId("mfa-secret").innerText()).replace(/\s/g, ""));
    await page.getByLabel("6-digit code from the app").fill(totp(secret));
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByTestId("recovery-codes")).toBeVisible();
    const recovery = (await page.getByTestId("recovery-codes").locator("li").allInnerTexts())[0];
    expect(recovery).toMatch(/^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/);

    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/login/);
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("heading", { name: "Two-factor authentication" })).toBeVisible();
    await page.goto("/app"); // no session yet: still sent to sign-in
    await expect(page).toHaveURL(/\/login/);
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("Code").fill(recovery); // the enrollment code's time step is used, so use a recovery code
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page).toHaveURL(/\/app$/);
    await expect(page.getByRole("link", { name: "Security" })).toBeVisible();
    expect(violations).toEqual([]);
  });

  test("support page is public, lists hardware and parts, shows no live network data (R-036)", async ({ page, request }) => {
    const violations: string[] = [];
    page.on("console", (m) => { if (/Content Security Policy/i.test(m.text())) violations.push(m.text()); });
    const r = await request.get("/support");
    expect(r.status()).toBe(200);
    expect(r.headers()["content-security-policy"]).toMatch(/script-src[^;]*'nonce-/);
    await page.goto("/");
    await page.getByRole("link", { name: "Support the network" }).first().click();
    await expect(page).toHaveURL(/\/support$/);
    await expect(page.getByRole("heading", { name: "Support the network", level: 1 })).toBeVisible();
    await expect(page.getByTestId("support-clusters").locator("h3")).toHaveCount(4);
    await expect(page.getByTestId("support-parts").locator("li")).toHaveCount(5);
    await expect(page.getByTestId("join-steps-builtin")).toBeVisible(); // this test server runs in built-in mode
    // SECURITY: no peer names, counts or users for an anonymous visitor (CWE-200).
    const text = await page.locator("main").innerText();
    expect(text).not.toMatch(/online|apex-a100|@e2e\.test/i);
    expect(violations).toEqual([]);
  });

  test("admin sees clusters, peers and users", async ({ page }) => {
    await page.goto("/login");
    await page.getByLabel("Email").fill(ADMIN.email);
    await page.getByLabel("Password").fill(ADMIN.password);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(/\/app$/);
    await page.getByRole("link", { name: "Overview" }).click();
    await expect(page.getByRole("heading", { name: "Network overview" })).toBeVisible();
    await expect(page.getByText("Apex", { exact: false }).first()).toBeVisible();
    await page.getByRole("link", { name: "Peers & models" }).click();
    await expect(page.getByText("Model slots (").first()).toBeVisible();
    await page.getByRole("link", { name: "Users & caps" }).click();
    await expect(page.getByRole("heading", { name: "Users & caps" })).toBeVisible();
    // Admins also get the operator checklist on Getting started (R-031).
    await page.getByRole("link", { name: "Getting started" }).click();
    await expect(page.getByTestId("admin-steps").locator("li")).toHaveCount(5);
  });
});

test.describe("phone layout", () => {
  // Regression: /app/welcome rendered 396 px wide at a 390 px viewport (horizontal scroll). No page of the app
  // may be wider than the screen at phone width, for a user and for an admin (the admin steps are the longest).
  test.use({ viewport: { width: 390, height: 844 } });
  const PAGES = ["/app/welcome", "/app", "/app/projects", "/app/keys", "/app/security", "/app/experimental"];

  async function signIn(page: import("@playwright/test").Page, email: string, password: string) {
    await page.goto("/login");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(password);
    await page.getByRole("button", { name: /Sign in|Log in/ }).click();
    await expect(page).toHaveURL(/\/app/);
  }
  async function overflow(page: import("@playwright/test").Page, deep: boolean) {
    // Also finds content poking out of the right edge inside a clipping container (scrollWidth alone misses that).
    return page.evaluate((deep) => {
      const inner = window.innerWidth;
      let max = document.documentElement.scrollWidth;
      for (const el of deep ? Array.from(document.querySelectorAll("main *")) : []) {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.right > max && getComputedStyle(el).position !== "fixed") max = Math.ceil(r.right);
      }
      return { scroll: max, inner };
    }, deep);
  }

  test("no page is wider than a 390 px screen (user and admin)", async ({ page }) => {
    await signIn(page, ADMIN.email, ADMIN.password);
    for (const p of PAGES) {
      await page.goto(p);
      await page.waitForLoadState("networkidle");
      const w = await overflow(page, p === "/app/welcome"); // welcome: also check clipped content
      expect(w.scroll, `${p} (admin) is ${w.scroll}px wide on a ${w.inner}px screen`).toBeLessThanOrEqual(w.inner);
    }
  });

  test("welcome page stays inside the screen for a long unbroken display name", async ({ page }) => {
    const email = `u${uniq()}@e2e.test`;
    const name = "N".repeat(60);
    const reg = await session("register", { email, name, password: "user-password-12345" });
    await reg.ctx.dispose();
    await signIn(page, email, "user-password-12345");
    await page.goto("/app/welcome");
    await page.waitForLoadState("networkidle");
    const w = await overflow(page, true);
    expect(w.scroll, `welcome is ${w.scroll}px wide on a ${w.inner}px screen`).toBeLessThanOrEqual(w.inner);
  });
});

test.describe("no inline style attributes (CSP style-src-attr 'none')", () => {
  // SECURITY regression (ASVS V14.4.3): the page CSP refuses style="…" attributes, so progress bars and charts are SVG
  // attributes. Every signed-in page must render with no CSP violation and no style attribute in the server HTML.
  const PAGES = ["/app/welcome", "/app", "/app/usage", "/app/projects", "/app/keys", "/app/security", "/app/experimental"];
  test("pages with bars render without CSP violations or style attributes", async ({ page }) => {
    const violations: string[] = [];
    page.on("console", (m) => { if (/Content Security Policy/i.test(m.text())) violations.push(m.text()); });
    await page.goto("/login");
    await page.getByLabel("Email").fill(ADMIN.email);
    await page.getByLabel("Password").fill(ADMIN.password);
    await page.getByRole("button", { name: /Sign in|Log in/ }).click();
    await expect(page).toHaveURL(/\/app/);
    expect((await page.request.get("/login")).headers()["content-security-policy"]).toContain("style-src-attr 'none'");
    for (const p of PAGES) {
      await page.goto(p);
      await page.waitForLoadState("networkidle");
      const html = await (await page.request.get(p)).text();
      expect(html, `${p} server HTML has a style attribute`).not.toMatch(/<[a-z][^>]*\sstyle="/i);
    }
    // The getting-started bar is drawn: an SVG rect whose width is the progress (0-100).
    await page.goto("/app/welcome");
    const w = await page.locator("[role=progressbar] svg rect").first().getAttribute("width");
    expect(Number(w)).toBeGreaterThanOrEqual(0); expect(Number(w)).toBeLessThanOrEqual(100);
    expect(violations).toEqual([]);
  });
});
