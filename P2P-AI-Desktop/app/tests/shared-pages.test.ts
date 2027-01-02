/**
 * shared-pages.test.ts -- the pure logic of the "Shared pages" page: what Enter, a typed mark and the arrows do, and the words
 * for the state of a page. Security: a change always names what the person saw (rev), so nobody's text is replaced unseen.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { PageBlock, SharedPage } from "../src/ipc.ts";
import { content, enter, moveBlock, numberOf, pageState, setBlock, syncProblems, typedMark } from "../src/sharedPages.ts";
import { pagesFor } from "../src/view.ts";

const b = (id: string, kind: string, text: string, indent = 0): PageBlock => ({ id, rev: `r${id}`, kind, text, indent, done: false });

test("Enter splits a text, goes on in a list and ends an empty list", () => {
  const p = b("a", "h1", "Hello world");
  assert.deepEqual(enter(p, "Hello world", 5, 6), { added: 1, edits: [
    { do: "set", id: "a", rev: "ra", block: { kind: "h1", text: "Hello", indent: 0, done: false } },
    { do: "add", after: "a", block: { kind: "p", text: "world" } }] });
  assert.deepEqual(enter(p, "Hello world", 11, 11).edits, [{ do: "add", after: "a", block: { kind: "p", text: "" } }], "an unchanged text is not written again");
  const t = { ...b("t", "todo", "one", 2), done: true };
  assert.deepEqual(enter(t, "one", 3, 3).edits, [{ do: "add", after: "t", block: { kind: "todo", text: "", indent: 2, done: false } }]);
  assert.deepEqual(enter({ ...t, text: "" }, "", 0, 0), { added: -1, edits: [{ do: "set", id: "t", rev: "rt", block: { kind: "p", text: "", indent: 0, done: false } }] });
});

test("typed marks change the kind of a plain text only", () => {
  assert.deepEqual(typedMark(b("a", "p", "- milk")), { kind: "li", text: "milk", indent: 0, done: false });
  for (const [text, kind] of [["# x", "h1"], ["### x", "h3"], ["1. x", "ol"], ["[] x", "todo"], ["[ ] x", "todo"], ["> x", "quote"]]) assert.equal(typedMark(b("a", "p", text))?.kind, kind);
  for (const x of [b("a", "p", "-milk"), b("a", "p", "a - b"), b("a", "code", "# x")]) assert.equal(typedMark(x), null);
});

test("moving, numbering and content", () => {
  const l = [b("a", "ol", ""), b("b", "ol", "", 1), b("c", "ol", "", 1), b("d", "ol", ""), b("e", "p", ""), b("f", "ol", "")];
  assert.deepEqual(l.map((_, i) => (l[i].kind === "ol" ? numberOf(l, i) : 0)), [1, 1, 2, 2, 0, 1]);
  assert.deepEqual(moveBlock(l, "c", -1), { do: "move", id: "c", after: "a" });
  assert.deepEqual(moveBlock(l, "b", -1), { do: "move", id: "b", after: "" });
  assert.deepEqual(moveBlock(l, "b", 1), { do: "move", id: "b", after: "c" });
  assert.equal(moveBlock(l, "a", -1), null);
  assert.equal(moveBlock(l, "f", 1), null);
  assert.equal(moveBlock(l, "none", 1), null);
  assert.deepEqual(content({ kind: "p", text: "x" }), { kind: "p", text: "x", indent: 0, done: false });
  assert.deepEqual(setBlock({ ...b("a", "p", "mine"), others: [{ kind: "p", text: "theirs" }] }, {}), { do: "set", id: "a", rev: "ra", block: { kind: "p", text: "mine", indent: 0, done: false } });
});

test("the state of a page in words", () => {
  const p: SharedPage = { id: "s", kind: "page", title: "T", role: "owner", me: "m", members: [], providers: 1, synced: 1000, waiting: false };
  const now = 1_000_000 + 5 * 60_000;
  assert.deepEqual(pageState(p, now), { tone: "ok", text: "Up to date, 5 min ago." });
  assert.match(pageState({ ...p, waiting: true }, now).text, /^Changes wait/);
  assert.equal(pageState({ ...p, providers: 0 }, now).tone, "muted");
  assert.equal(pageState({ ...p, synced: 0 }, now).tone, "warn");
  assert.equal(pageState({ ...p, removed: true }, now).tone, "err");
  assert.deepEqual(syncProblems({ problems: ["Bob: bad_copy"], providers: [{ provider: "ab".repeat(32), ok: false, error: "x" }, { ok: true }] }), ["Bob: bad_copy", "Provider abababab: x"]);
  assert.deepEqual(syncProblems(null), []);
  for (const role of ["node", "both", "gateway"] as const) assert.ok(pagesFor(role).some((x) => x.id === "pages" && x.built));
});
