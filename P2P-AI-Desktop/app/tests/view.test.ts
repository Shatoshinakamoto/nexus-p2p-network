/**
 * view.test.ts -- unit tests for view.ts, the React shell's pure logic (redesign R1 and R2).
 *
 * Purpose: pins which pages each role sees, the theme allow-list, and the R2 helpers (container badge tone, durations,
 * compact numbers, the log filter). Runs under `node --test` with no browser.
 * Security exercised: the theme value is allow-listed (CWE-20); the log filter treats typed text as plain text, never
 * as a regex, so a pattern like "(a+)+$" is harmless (CWE-1333).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { agentContext, bytesText, compact, containerTone, duration, effortLabel, filterLines, pagesFor, readThemePref, resolvePage } from "../src/view.ts";

test("a node-only computer sees no gateway page; the R2 gateway pages exist for both and gateway", () => {
  const node = pagesFor("node").map((p) => p.id);
  for (const id of ["overview", "jobs", "audit", "tools", "catalog", "nodes", "keys"]) assert.ok(!node.includes(id as never), id);
  assert.ok(node.includes("containers"));
  const gw = pagesFor("gateway").map((p) => p.id);
  for (const id of ["overview", "jobs", "audit", "tools", "catalog", "containers"]) assert.ok(gw.includes(id as never), id);
  assert.equal(resolvePage("node", "audit"), "home");
  assert.equal(resolvePage("both", "audit"), "audit");
  assert.ok(pagesFor("both").filter((p) => ["overview", "jobs", "audit", "containers"].includes(p.id)).every((p) => p.built));
});

test("the Connectivity page is built and offered in every role (ADR-026 phase 5)", () => {
  for (const role of ["node", "both", "gateway"] as const) {
    const c = pagesFor(role).find((p) => p.id === "connectivity");
    assert.ok(c && c.built && !c.bottom, role);
  }
});

test("theme preference is allow-listed", () => {
  assert.equal(readThemePref("dark"), "dark");
  assert.equal(readThemePref("<script>"), "system");
  assert.equal(readThemePref(null), "system");
});

test("container tone follows state and health", () => {
  assert.equal(containerTone("running", "healthy"), "ok");
  assert.equal(containerTone("running", ""), "ok");
  assert.equal(containerTone("running", "starting"), "warn");
  assert.equal(containerTone("running", "unhealthy"), "err");
  assert.equal(containerTone("exited", ""), "warn");
  assert.equal(containerTone("created", ""), "muted");
});

test("durations and compact numbers read well", () => {
  assert.equal(duration(42), "42 s");
  assert.equal(duration(600), "10 min");
  assert.equal(duration(7260), "2 h 1 min");
  assert.equal(duration(3 * 86400 + 7200), "3 d 2 h");
  assert.equal(duration(-1), "-");
  assert.equal(duration(Number.NaN), "-");
  assert.equal(compact(950), "950");
  assert.equal(compact(1234), "1.2k");
  assert.equal(compact(52000), "52k");
  assert.equal(compact(4_500_000), "4.5M");
  assert.equal(bytesText(512), "512 B");
  assert.equal(bytesText(4_683_087_332), "4.7 GB");
  assert.equal(bytesText(19_000_000_000), "19 GB");
  assert.equal(bytesText(-1), "-");
  assert.equal(bytesText(Number.NaN), "-");
});

test("the log filter is a plain, case-insensitive substring test with a line cap", () => {
  const text = "a INFO up\nb error 429\nc Error again\nd (a+)+$ literal";
  assert.deepEqual(filterLines(text, "error", 10), ["b error 429", "c Error again"]);
  assert.deepEqual(filterLines(text, "(a+)+$", 10), ["d (a+)+$ literal"]);
  assert.deepEqual(filterLines(text, "", 2), ["c Error again", "d (a+)+$ literal"], "newest lines kept");
});

test("the Account page (ADR-030 A3) is built and offered in every role, in the bottom group", () => {
  for (const role of ["node", "both", "gateway"] as const) {
    const a = pagesFor(role).find((p) => p.id === "account");
    assert.ok(a && a.built && a.bottom && !a.gatewayOnly, role);
  }
  assert.equal(resolvePage("node", "account"), "account");
});

test("the Coding agents page is offered in every role (B4 agents matrix)", () => {
  for (const role of ["node", "both", "gateway"] as const) {
    const c = pagesFor(role).find((p) => p.id === "coding");
    assert.ok(c && c.built && !c.gatewayOnly, role);
  }
});

test("the Agent waits & safety page is built and offered in every role (Wave N6)", () => {
  for (const role of ["node", "both", "gateway"] as const) {
    const w = pagesFor(role).find((p) => p.id === "waits");
    assert.ok(w && w.built && !w.bottom && !w.gatewayOnly && w.label === "Agent waits & safety", role);
  }
  assert.equal(resolvePage("node", "waits"), "waits");
});

test("agent context window: digits only, 8192..2000000 (CWE-20)", () => {
  assert.equal(agentContext("131072"), 131072);
  assert.equal(agentContext(" 8192 "), 8192);
  assert.equal(agentContext("2000000"), 2000000);
  for (const bad of ["", "8191", "2000001", "-9000", "1e6", "131072.5", "0x20000", "12345678", "<b>1</b>"]) assert.equal(agentContext(bad), null, bad);
  assert.equal(effortLabel("off"), "Off (no thinking)");
  assert.equal(effortLabel("<i>x</i>"), "<i>x</i>"); // unknown values pass through as text, React renders them as text
});
