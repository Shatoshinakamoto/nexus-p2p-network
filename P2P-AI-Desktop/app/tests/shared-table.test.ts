/** shared-table.test.ts -- the pure logic of shared tables (src/table.ts): filters, boards, calendars, forms, hostile values. */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { SharedPage } from "../src/ipc.ts";
import {
  asked, fits, formProblems, lanes, lines, monthLater, moveColumn, readFilters, rowsOf, rowTitle, startMonth, tableOf, toggled, visible, weeks, writeFilters,
} from "../src/table.ts";

const page: SharedPage = {
  id: "s", kind: "table", title: "T", role: "owner", me: "m", members: [], providers: 1, synced: 1, waiting: false,
  parts: [
    { id: "a", is: "col", fields: { name: "Name" } }, { id: "b", is: "col", fields: { name: "State", type: "choice", options: "new\n\n done \nnew" } },
    { id: "c", is: "col", fields: { name: "Day", type: "date" } },
    { id: "v", is: "view", fields: { hide: "a,gone" } },
    { id: "f", is: "form", fields: { cols: "b,a", need: "a" } },
    { id: "r1", is: "row", fields: { a: "One", b: "done", c: "2026-12-24" } }, { id: "r2", is: "row", fields: { b: "odd" } }, { id: "r3", is: "row", fields: { c: "soon" } },
  ],
  shown: { v: ["r2", "r1", "ghost"] },
};
const t = tableOf(page);

test("a view shows its rows in the program's order and hides its columns", () => {
  assert.deepEqual(rowsOf(page, t, "v").map((r) => r.id), ["r2", "r1"]);
  assert.deepEqual(rowsOf(page, t, "deleted").map((r) => r.id), ["r1", "r2", "r3"]);
  assert.deepEqual(visible(t, t.views[0]).map((c) => c.id), ["b", "c"]);
  assert.deepEqual(t.columns[1].options, ["new", "done"]);
  assert.deepEqual([...t.rows.values()].map((r) => rowTitle(t, r)), ["One", "odd", "soon"]);
  assert.equal(rowTitle({ ...t, columns: [...t.columns].reverse() }, page.parts![5]), "One", "text goes before a state or a day");
  assert.equal(rowTitle(t, { id: "x", is: "row", fields: {} }), "Empty row");
});

test("a board has the choices, then other values, then rows without one; no row is lost", () => {
  const l = lanes([...t.rows.values()], t.columns[1]);
  assert.deepEqual(l.map((x) => [x.value, x.rows.map((r) => r.id)]), [["new", []], ["done", ["r1"]], ["odd", ["r2"]], ["", ["r3"]]]);
  assert.deepEqual(lanes([], { id: "x", name: "", type: "check", options: [] }).map((x) => x.value), ["yes", ""]);
});

test("the days of a month", () => {
  const w = weeks("2026-12"); // starts on a Tuesday
  assert.deepEqual([w.length, w[0][0], w[0][1], w[4][3], w[4][4]], [5, null, "2026-12-01", "2026-12-31", null]);
  assert.equal(weeks("2028-02").flat().filter(Boolean).length, 29);
  assert.equal(weeks("2027-02")[0][0], "2027-02-01");
  assert.deepEqual([monthLater("2026-12", 1), monthLater("2026-01", -1)], ["2027-01", "2025-12"]);
  const rows = [...t.rows.values()];
  assert.equal(startMonth(rows, "c", "2026-12-26"), "2026-12");
  assert.equal(startMonth([], "c", "2027-03-01"), "2027-03");
});

test("filters are read and written the same", () => {
  const s = "a has two words\nb is \nc empty";
  assert.deepEqual(readFilters(s), [{ column: "a", test: "has", text: "two words" }, { column: "b", test: "is", text: "" }, { column: "c", test: "empty", text: "" }]);
  assert.equal(writeFilters(readFilters(s)), s);
  assert.equal(writeFilters([{ column: "a", test: "is", text: "x\nb filled" }]), "a is x b filled", "a text cannot add a second condition");
  assert.deepEqual(readFilters(undefined), []);
});

test("lists of columns and the order of columns", () => {
  assert.equal(toggled("c,gone", "a", true, ["a", "b", "c"]), "a,c");
  assert.equal(toggled("a", "a", false, ["a"]), "");
  assert.deepEqual(moveColumn(t, "c", -1), { do: "move", id: "c", after: "a" });
  assert.deepEqual(moveColumn(t, "b", -1), { do: "move", id: "b", after: "" });
  assert.deepEqual(moveColumn(t, "a", 1), { do: "move", id: "a", after: "b" });
  assert.equal(moveColumn(t, "a", -1), null);
  assert.deepEqual(lines(" a \n\na\nb"), ["a", "b"]);
});

test("values and the answers to a form", () => {
  for (const [type, good, bad] of [["number", "-12.5", "12,5"], ["date", "2028-02-29", "2027-02-29"], ["link", "https://example.org/a", "javascript:alert(1)"], ["check", "yes", "no"]]) {
    assert.ok(fits(type, good) && !fits(type, bad) && fits(type, ""), type);
  }
  const columns = asked(t, t.forms[0]);
  assert.deepEqual(columns.map((c) => [c.id, c.need]), [["a", true], ["b", false]]);
  const form = { title: "F", columns: [...columns, { id: "n", name: "N", type: "number" }] };
  assert.deepEqual(Object.keys(formProblems(form, { n: "x" })), ["a", "n"]);
  assert.deepEqual(formProblems(form, { a: "me", n: "1" }), {});
});
