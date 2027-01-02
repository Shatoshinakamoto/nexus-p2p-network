// File: decentralized/web/tests/Choices.test.tsx (the master web app keeps an identical copy)
// Purpose: the shared pick-or-type field and its lists (src/choices.tsx): suggestions are offered, typing still works,
//   repeats and floods are cut, and text from the gateway stays text (CWE-79, CWE-400).
// Security: made-up values only.
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, expect, test } from "vitest";
import { CLUSTER_NAMES, ChoiceInput, IMPROVE_GOALS, MAX_CHOICES, PROJECT_COUNTS, TOKEN_CAPS, nextInList, toChoices, type Choice } from "../src/choices";

afterEach(cleanup);
/** A field with its own state, as the pages use it. */
function Field({ choices }: { choices: readonly (string | Choice)[] }) {
  const [v, setV] = useState("");
  return <label>Name<ChoiceInput choices={choices} maxLength={20} value={v} onChange={(e) => setV(e.target.value)} /></label>;
}

test("a field offers its choices and still takes any other text", () => {
  render(<Field choices={["a", { value: "b", label: "<b>words</b>" }]} />);
  const box = screen.getByLabelText<HTMLInputElement>("Name");
  const list = document.getElementById(box.getAttribute("list")!)!;
  expect(Array.from(list.querySelectorAll("option"), (o) => o.value)).toEqual(["a", "b"]);
  expect(list.querySelector("b")).toBeNull(); // a label is never read as HTML
  fireEvent.change(box, { target: { value: "own text" } });
  expect(box.value).toBe("own text");
  expect(box.maxLength).toBe(20);
});

test("an empty list gives a plain field", () => {
  render(<Field choices={[]} />);
  expect(screen.getByLabelText("Name").hasAttribute("list")).toBe(false);
  expect(document.querySelector("datalist")).toBeNull();
});

test("two fields on one page keep their own lists", () => {
  render(<><Field choices={["a"]} /><Field choices={["b"]} /></>);
  const ids = screen.getAllByLabelText("Name").map((x) => x.getAttribute("list"));
  expect(new Set(ids).size).toBe(2);
});

test("toChoices drops empty and repeated values and caps the length", () => {
  expect(toChoices(["", "a", { value: "a", label: "again" }, "b"])).toEqual([{ value: "a" }, { value: "b" }]);
  expect(toChoices(Array.from({ length: MAX_CHOICES + 50 }, (_, i) => String(i))).length).toBe(MAX_CHOICES);
});

test("nextInList offers the next entry of a comma-separated field", () => {
  expect(nextInList("", ["a", "b"]).map((c) => c.value)).toEqual(["a", "b"]);
  expect(nextInList("a,", ["a", "b"]).map((c) => c.value)).toEqual(["a,b"]);
  expect(nextInList("a,b", ["a", "b", "c"]).map((c) => c.value)).toEqual(["a,b", "a,c"]);
  expect(nextInList("a,", ["a"], true).map((c) => c.value)).toEqual(["a,a"]);
});

test("the ready-made lists keep to the limits of the fields that show them", () => {
  expect(TOKEN_CAPS.every((c) => /^[1-9][0-9]*$/.test(c.value))).toBe(true);
  expect(PROJECT_COUNTS.every((c) => /^[1-9][0-9]*$/.test(c))).toBe(true);
  expect(IMPROVE_GOALS.every((g) => g.length >= 3 && g.length <= 1000)).toBe(true);
  expect(CLUSTER_NAMES.every((c) => /^[a-z0-9-]{1,32}$/.test(c.value))).toBe(true);
});
