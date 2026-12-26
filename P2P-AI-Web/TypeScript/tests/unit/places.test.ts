// Tests for the words of the place picker (src/lib/places.ts): nothing unknown is shown as contained (CWE-451), and
// the picker sends exactly the ticked places.
import { describe, expect, it } from "vitest";
import { PLACES, placeLabel, runOn, wall } from "@/lib/places";

describe("places", () => {
  it("never shows an unknown place or wall as a safe one", () => {
    expect(placeLabel("mine")).toBe("My own computer");
    for (const v of ["", undefined, "MINE", { a: 1 }]) expect(placeLabel(v)).toBe("Unknown place");
    expect([wall("vm").tone, wall("container").tone, wall("host").tone]).toEqual(["green", "green", "amber"]);
    for (const v of ["", undefined, null, "Container", "sandbox"]) expect(wall(v).tone).toBe("slate");
  });
  it("sends the ticked places in the gateway's order, none as an empty list and all as no limit", () => {
    expect(runOn(new Set(["gateway", "mine"]))).toEqual(["mine", "gateway"]);
    expect(runOn(new Set(["elsewhere"]))).toEqual([]);
    expect(runOn(new Set(PLACES.map((p) => p.id)))).toBeNull();
  });
});
