/**
 * local-boards.test.ts -- unit tests for localBoards.ts (PRC-G-28): editing operations, validation on load, caps.
 * Security exercised: hostile stored JSON fails closed (CWE-20), size and count caps (CWE-400), control characters
 * removed (CWE-117), duplicate ids replaced.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import * as B from "../src/localBoards.ts";

const mem = () => { const m = new Map<string, string>(); return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) }; };
const seed = () => { let st = B.addBoard(B.emptyStore(), "Plan", "task"); const b = st.boards[0]; st = B.addCard(st, b.id, b.columns[0].id, "write tests"); return st; };

test("add, rename, complete, move, delete a card", () => {
  let st = seed(); const b = () => st.boards[0]; const card = () => b().columns[0].cards[0];
  st = B.renameCard(st, b().id, card().id, "write more tests"); assert.equal(card().text, "write more tests");
  st = B.toggleCard(st, b().id, card().id); assert.equal(card().done, true);
  const id = card().id; st = B.moveCard(st, b().id, id, b().columns[2].id);
  assert.equal(b().columns[0].cards.length, 0); assert.equal(b().columns[2].cards[0].id, id);
  st = B.deleteCard(st, b().id, id); assert.equal(b().columns[2].cards.length, 0);
});
test("reorder columns, ends stay put", () => {
  let st = seed(); const b = () => st.boards[0]; const first = b().columns[0].id;
  st = B.moveColumn(st, b().id, first, 1); assert.equal(b().columns[1].id, first);
  st = B.moveColumn(st, b().id, b().columns[0].id, -1); assert.equal(b().columns.length, 3);
});
test("empty text and unknown ids change nothing; text is cleaned", () => {
  const st = seed(); const b = st.boards[0];
  assert.deepEqual(B.addCard(st, b.id, b.columns[0].id, "  \n "), st);
  assert.deepEqual(B.moveCard(st, b.id, "nope", b.columns[1].id), st);
  assert.equal(B.cleanText("a\u0000b\nc\u001b[31m"), "a b c [31m");
  assert.equal(B.cleanText("x".repeat(999)).length, B.MAX_TEXT);
});
test("card cap per board", () => {
  let st = seed(); const b = st.boards[0];
  for (let i = 0; i < B.MAX_CARDS + 10; i++) st = B.addCard(st, b.id, b.columns[0].id, "c" + i);
  assert.equal(st.boards[0].columns.flatMap((c) => c.cards).length, B.MAX_CARDS);
});
test("save and load round trip; storage-less and oversized saves refuse", () => {
  const s = mem(), st = seed(); assert.ok(B.saveStore(s, st)); assert.deepEqual(B.loadStore(s), st);
  assert.equal(B.saveStore(null, st), false);
  let big = B.addBoard(B.emptyStore(), "B", "goal"); const bb = big.boards[0];
  for (let i = 0; i < 200; i++) big = B.addCard(big, bb.id, bb.columns[0].id, "y".repeat(B.MAX_TEXT));
  const many = { v: 1, boards: Array.from({ length: 20 }, () => big.boards[0]) };
  assert.equal(B.saveStore(mem(), many), false);
});
test("hostile stored text fails closed or is cleaned", () => {
  assert.deepEqual(B.parseStore("{not json"), B.emptyStore());
  assert.deepEqual(B.parseStore(null), B.emptyStore());
  assert.deepEqual(B.parseStore(JSON.stringify({ v: 2, boards: [] })), B.emptyStore());
  assert.deepEqual(B.parseStore("x".repeat(B.MAX_BYTES + 1)), B.emptyStore());
  assert.deepEqual(B.parseStore(JSON.stringify({ v: 1, boards: [{ kind: "evil", columns: [] }, 7, null] })).boards, []);
  const dup = JSON.stringify({ v: 1, boards: [{ id: "b", name: "<img onerror=x>\u0007", kind: "task", columns: [{ id: "c", title: "T", cards: [{ id: "k", text: "a", done: true }, { id: "k", text: "b" }, { id: "z", text: "" }, "str"] }] }] });
  const p = B.parseStore(dup).boards[0];
  assert.equal(p.name, "<img onerror=x>"); // kept as text, control char gone
  assert.ok(!/[\u0000-\u001f]/.test(p.name));
  const cards = p.columns[0].cards; assert.equal(cards.length, 2); assert.notEqual(cards[0].id, cards[1].id); assert.equal(cards[1].done, false);
  const manyCols = JSON.stringify({ v: 1, boards: [{ kind: "task", columns: Array.from({ length: 50 }, () => ({ cards: [] })) }] });
  assert.equal(B.parseStore(manyCols).boards[0].columns.length, B.MAX_COLUMNS);
});
