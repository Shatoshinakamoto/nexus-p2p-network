// File: decentralized/web/src/choices.tsx (the master web app keeps an identical copy in master/web/src/choices.tsx)
// Purpose: text fields that also offer a list to pick from (owner goal A-9: pick instead of typing). ChoiceInput is an
//   ordinary <input> joined to a native <datalist>, plus the ready-made lists several pages share.
// Inputs: the field's value and its choices (constants, or names the gateway sent). Outputs: the text the person picked
//   or typed, through onChange, exactly like a plain input.
// Security controls:
//   - A choice is only a suggestion: every page and the gateway check the value as before, so a list never widens what is
//     accepted (CWE-20, CWE-602).
//   - Choices from the gateway become option attributes set by React, never HTML (CWE-79), and at most MAX_CHOICES are
//     drawn (CWE-400).
//   - No list is offered for passwords, codes or keys, and none is stored (CWE-522).
// Dependencies: React only. The native list was chosen because it works with a keyboard, a screen reader and a phone's
//   own picker without a package or an inline style (strict CSP).
import { useId, type InputHTMLAttributes } from "react";

/** One suggestion: the value put in the field, and optional words shown beside it. */
export interface Choice { value: string; label?: string }

/** Most suggestions drawn for one field. The time zone list has about 420. */
export const MAX_CHOICES = 600;

/**
 * Cleans a list of suggestions: strings become choices, empty and repeated values go, the length is capped.
 * @param list strings or choices
 */
export function toChoices(list: readonly (string | Choice)[]): Choice[] {
  const seen = new Set<string>(); const out: Choice[] = [];
  for (const x of list) {
    const c = typeof x === "string" ? { value: x } : x;
    if (!c.value || seen.has(c.value)) continue;
    seen.add(c.value); out.push(c);
    if (out.length >= MAX_CHOICES) break; // SECURITY: a long answer cannot flood the page (CWE-400)
  }
  return out;
}

/**
 * Suggestions for a comma-separated field: each choice is offered after what is already typed, so the list keeps working
 * for the second and third entry. Entries already in the field are not offered again unless `repeat` is set.
 */
export function nextInList(value: string, list: readonly (string | Choice)[], repeat = false): Choice[] {
  const cut = value.lastIndexOf(",");
  const head = cut < 0 ? "" : value.slice(0, cut + 1);
  const used = new Set(head.split(",").map((x) => x.trim()));
  return toChoices(list).filter((c) => repeat || !used.has(c.value)).map((c) => ({ ...c, value: head + c.value }));
}

/**
 * A text field with suggestions. Takes every ordinary input attribute; typing anything else always works.
 * @param choices what to offer; an empty list gives a plain input
 */
export function ChoiceInput({ choices, ...rest }: { choices: readonly (string | Choice)[] } & Omit<InputHTMLAttributes<HTMLInputElement>, "list">) {
  const id = useId();
  const list = toChoices(choices);
  return <>
    <input {...rest} list={list.length ? id : undefined} />
    {list.length > 0 && <datalist id={id}>{list.map((c) => <option key={c.value} value={c.value} label={c.label} />)}</datalist>}
  </>;
}

/** Common monthly token caps for an API key. */
export const TOKEN_CAPS: readonly Choice[] = [
  { value: "100000", label: "100 thousand: trying it out" }, { value: "1000000", label: "1 million: light use" },
  { value: "10000000", label: "10 million: daily use" }, { value: "100000000", label: "100 million: a team" },
];
/** Project counts for the hub's "what if" view. */
export const PROJECT_COUNTS: readonly string[] = ["1", "5", "10", "25", "50", "100", "250", "1000"];
/** Example goals for an Auto Improve mission: a start to edit, not a fixed set. */
export const IMPROVE_GOALS: readonly string[] = [
  "Find bugs and suggest a fix for each", "Add tests for the parts that have none", "Make the README clear for a new user",
  "Look for security problems and suggest fixes", "Find slow code and suggest something faster", "Remove code that nothing uses",
];
/** Usual names for a group of gateways (a-z, 0-9 and -). */
export const CLUSTER_NAMES: readonly Choice[] = [
  { value: "home", label: "machines at home" }, { value: "office", label: "machines at work" }, { value: "lab", label: "machines for tests" },
  { value: "gpu", label: "machines with a graphics card" }, { value: "backup", label: "used when others are busy" },
];
