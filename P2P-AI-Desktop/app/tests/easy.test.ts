/**
 * easy.test.ts -- unit tests for easy.ts, the rules behind the pickers, the simple view and the search (UIX-30).
 *
 * Purpose: pins what each view level shows, that nothing becomes unreachable, and which choices fields offer.
 * Security exercised: suggested file names hold no folder (CWE-22); the stored level is allow-listed (CWE-20); typed
 * text is never a regex (CWE-1333); one setting stays one line (CWE-93); lists are bounded (CWE-400).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { digestChoices, filterChoices, goalsFor, hiddenCount, MAX_CHOICES, modelChoices, optionChoices, optionFileKind, pickInto, putSettings, readLevel, search, settingChoices, settingValues, sidebarGroups, stepNumber, suggestFileName } from "../src/easy.ts";
import { pagesFor, ROLES } from "../src/view.ts";

test("the full view lists every page of every role once, and the simple view leaves none unreachable", () => {
  for (const role of ROLES) {
    const want = pagesFor(role).filter((p) => !p.bottom).map((p) => p.id).sort();
    assert.deepEqual(sidebarGroups(role, "all", "home").flatMap((g) => g.pages.map((p) => p.id)).sort(), want, role);
    assert.equal(hiddenCount(role, "all", "home"), 0);
    const simple = sidebarGroups(role, "simple", "home").flatMap((g) => g.pages.map((p) => p.id));
    assert.equal(simple.length + hiddenCount(role, "simple", "home"), want.length);
    assert.ok(simple.length < want.length);
    // Every page, hidden or not, is found by its own name; every goal opens a page the role has.
    for (const p of pagesFor(role)) assert.ok(search(role, p.label).some((f) => f.page === p.id), p.label);
    for (const g of goalsFor(role)) assert.ok(pagesFor(role).some((p) => p.id === g.page), g.title);
  }
});

test("the open page stays in the sidebar of the simple view", () => {
  assert.ok(!sidebarGroups("both", "simple", "home").some((g) => g.pages.some((p) => p.id === "audit")));
  assert.ok(sidebarGroups("both", "simple", "audit").some((g) => g.pages.some((p) => p.id === "audit")));
});

test("the stored level is allow-listed", () => {
  assert.equal(readLevel("all"), "all");
  for (const bad of [null, "", "ALL", "<b>"]) assert.equal(readLevel(bad), "simple");
});

test("search takes several words, puts titles first and treats a pattern as text", () => {
  assert.equal(search("both", "give access")[0].page, "keys");
  assert.equal(search("both", "log")[0].page === "audit" || search("both", "log")[0].page === "catalog" || search("both", "log")[0].page === "containers", true);
  assert.deepEqual(search("both", "(a+)+$"), []);
  assert.ok(!search("node", "audit").some((f) => f.page === "audit"), "a node-only computer has no audit log");
});

test("choices are filtered by value, label and note, kept once and bounded", () => {
  const list = [{ value: "a", label: "One" }, { value: "b", note: "second" }, { value: "a" }];
  assert.deepEqual(filterChoices(list, "").map((c) => c.value), ["a", "b"]);
  assert.deepEqual(filterChoices(list, "SECOND").map((c) => c.value), ["b"]);
  assert.equal(filterChoices(Array.from({ length: 1000 }, (_, i) => ({ value: String(i) })), "").length, MAX_CHOICES);
});

test("a pick joins a comma-separated list, replacing only the entry being typed", () => {
  assert.equal(pickInto("", "x", false), "x");
  assert.equal(pickInto("a:1, ll", "llama:1b", true), "a:1, llama:1b");
  assert.equal(pickInto("a:1, b:2", "c:3", false), "a:1, b:2, c:3");
  assert.equal(pickInto("a:1", "a:1", false), "a:1");
});

test("steps stay inside the limits and keep decimals clean", () => {
  assert.equal(stepNumber("8", 1, { min: 4, max: 8 }), "8");
  assert.equal(stepNumber("4", -1, { min: 4 }), "4");
  assert.equal(stepNumber("", 1, { min: 4 }), "4");
  assert.equal(stepNumber("abc", -1, {}), "0");
  assert.equal(stepNumber("0.2", 1, { step: 0.1 }), "0.3");
});

test("a suggested file name never names a folder", () => {
  assert.equal(suggestFileName("Alice M.", "key", "k"), "Alice-M.key");
  for (const bad of ["../../etc/passwd", "C:\\x", "..", "a/b", "\u202ekey"]) assert.match(suggestFileName(bad, "key", "k"), /^[A-Za-z0-9_][A-Za-z0-9._-]*\.key$/);
  assert.equal(suggestFileName("///", "key", "fallback"), "fallback.key");
});

test("model names come once with every place they were seen; digests belong to the chosen model", () => {
  const h = "ab".repeat(32);
  const s = {
    catalog: [{ name: "m:1", digest: `sha256:${h}` }, { name: "n:1", digest: "" }],
    local: [{ name: "m:1", digest: h, parameter_size: "1B", quantization: "Q4" }],
    nodes: [{ node_name: "blue", models: ["m:1", "x".repeat(201)] }],
  };
  const c = modelChoices(s);
  assert.deepEqual(c.map((x) => x.value), ["m:1", "n:1"]);
  assert.equal(c[0].note, "in the gateway's catalog; on this computer, 1B, Q4; on blue");
  assert.deepEqual(digestChoices(s, "m:1").map((x) => x.value), ["", `sha256:${h}`], "the same digest is offered once");
  assert.deepEqual(digestChoices(s, "n:1").map((x) => x.value), [""]);
  assert.deepEqual(modelChoices({}), []);
});

test("option choices respect the range and this computer", () => {
  const o = { id: "windows-cpus", type: "number" as const, range: { min: 1, max: 64 } };
  assert.deepEqual(optionChoices(o, { cpus: 4 }).map((c) => c.value), ["2", "4"]);
  assert.equal(optionChoices(o, { cpus: null }).length, 4);
  assert.deepEqual(optionChoices({ id: "gateway-url", type: "text" }, { cpus: 4 }), []);
  assert.equal(optionFileKind("split-model-file"), "gguf");
  assert.equal(optionFileKind("anything"), "any");
});

test("settings: secrets are not offered, values fit the range, and one pair stays one line", () => {
  const base = { default: "", min: null, max: null, options: [] as string[], help: "" };
  const list = [{ ...base, key: "RATE", kind: "number", default: "10", min: 0, max: 30 }, { ...base, key: "ADMIN_KEY", kind: "secret" }, { ...base, key: "MODE", kind: "choice", default: "a", options: ["a", "b"] }];
  assert.deepEqual(settingChoices(list).map((c) => c.value), ["RATE", "MODE"]);
  assert.deepEqual(settingValues(list[0]).map((c) => c.value), ["5", "10", "20"]);
  assert.deepEqual(settingValues(list[2]).map((c) => c.value), ["a", "b"]);
  assert.deepEqual(settingValues({ ...base, key: "ON", kind: "bool", default: "true" }).map((c) => c.value), ["true", "false"]);
  assert.equal(putSettings("# note\nGATEWAY_RATE=1\nMODE=a", [["RATE", "5"]]), "# note\nMODE=a\nRATE=5");
  assert.equal(putSettings("", [["RATE", "5\nADMIN_KEY=x"]]), "RATE=5 ADMIN_KEY=x");
});
