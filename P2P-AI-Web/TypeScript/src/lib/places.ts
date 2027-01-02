// Words and choices for "where do my tools run" (docs/features/tool-places.md), shared by the Agent runs page and its
// tests. The gateway enforces the choice (tool_route.go); this file only names it.
// SECURITY: an unknown place or wall is shown as unknown, never as something safer than it is (CWE-451).
// Dependencies: none.

/** Places in the order they are shown; the ids are the gateway's. */
export const PLACES = [
  { id: "provider", label: "A provider's machine", text: "Commands, tests and file tools run in a container on the computer that serves the project." },
  { id: "mine", label: "My own computer", text: "Tools that you share from NEXUS Desktop. They run on your machine, behind the walls you set there." },
  { id: "member", label: "Another member's computer", text: "Tools that a member of the project shares. That member approves risky calls." },
  { id: "gateway", label: "The gateway", text: "Task board, project memory and other tools of the gateway itself. No code runs there." },
  { id: "service", label: "Connected services", text: "Services you signed in to through a connector." },
] as const;

export type Place = (typeof PLACES)[number]["id"];

/** Name of a place for a badge; an unknown id is said to be unknown. */
export const placeLabel = (id: unknown): string => PLACES.find((p) => p.id === id)?.label ?? "Unknown place";

/**
 * What stands between a shared tool and the sharer's computer.
 * @param v `runs_in` of a share as the sharer's computer reported it.
 * @returns badge text and tone. Security: only "container" and "vm" read as walls; a missing or strange value does not.
 */
export function wall(v: unknown): { text: string; tone: "green" | "amber" | "slate" } {
  if (v === "vm") return { text: "in a VM", tone: "green" };
  if (v === "container") return { text: "in a container", tone: "green" };
  if (v === "host") return { text: "not contained", tone: "amber" };
  return { text: "walls not reported", tone: "slate" };
}

/**
 * The value of tools_run_on for a set of ticked places.
 * @returns null when every place is ticked (no limit), else the ticked ids in the gateway's order; [] switches all off.
 */
export function runOn(ticked: ReadonlySet<string>): Place[] | null {
  const l = PLACES.map((p) => p.id).filter((p) => ticked.has(p));
  return l.length === PLACES.length ? null : l;
}
